//! End-to-end security hardening regression tests for M20 Batch 4B
//! (`C1`..`C5`, `R-1`, `C-01`, `C-03`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use futures_util::stream;
use gap_core::clock::{Clock, SystemClock};
use gap_core::config::{GapConfig, LimitsConfig};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::ErrorCode;
use gap_core::ids::{BranchId, TenantId};
use gap_core::snapshot::{Snapshot, TrustTier};
use gap_core::traits::BoxFuture;
use gap_core::transport_mode::{HttpServerModeConfig, OfflineLanModeConfig};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, DescribeResponse, Limits,
    MutateResponse, MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol,
    QueryResponse, RowSetChunk, SideEffectHint, query_response,
};
use gap_ql::AllowAllVisibility;
use gap_route::{SearchRequest, search_snapshot};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::egress::EgressPolicy;
use gap_sec::pairing::{HybridPeerKeypair, LanTrustStore, SasConfirmation};
use gap_server::net_http_client::{HttpClient, HttpRequest};
use gap_server::net_lan_peer::{LanPeerRequest, LanPqcClient, LanPqcConfig};
use gap_server::{
    BranchBuildError, BranchFactory, BranchRuntime, DefaultBranchFactory, EmbeddedGatewayBuilder,
    ServerFile, assemble, assemble_default, derive_branch_uid, wrap_connector,
};
use gap_transport::engine::scope_snapshot_to_tenant;
use gap_transport::{Http3TlsConfig, router};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

const KEY_DEFAULT: &str = "gap_m20_default_key";
const KEY_ACME: &str = "gap_m20_acme_key";

fn base_config_toml(sqlite_path: &std::path::Path, inbound_enabled: bool) -> String {
    let hash_default = hex_encode(&blake3_hash(KEY_DEFAULT.as_bytes()));
    let hash_acme = hex_encode(&blake3_hash(KEY_ACME.as_bytes()));
    let escaped_sqlite = sqlite_path.display().to_string().replace('\\', "\\\\");
    format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{escaped_sqlite}"

[auth]
allow_anonymous = false

[federation]
node_id = "m20-node"
inbound_enabled = {inbound_enabled}

[[api_keys]]
id = "default-op"
key_hash = "{hash_default}"
tenant = "default"
scopes = ["read", "read:all", "write", "mutate:all"]

[[api_keys]]
id = "acme-op"
key_hash = "{hash_acme}"
tenant = "acme"
scopes = ["read", "read:all", "write", "mutate:all"]

[[branches]]
id = "shop"
protocol = "mcp"
[branches.mcp]
transport = "stdio"
command = "/bin/echo"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#
    )
}

fn echo_tenant_and_mutate_connector(
    seen_tenants: Arc<std::sync::Mutex<Vec<String>>>,
    mutate_calls: Arc<AtomicUsize>,
) -> MockConnector {
    let sdl = r#"
        type Note { id: ID! tenant: String! }
        type Query {
            whoamiTenant: String! @cost(weight: 1)
        }
        type Mutation {
            createNote(label: String!): Note! @cost(weight: 1) @compensate(with: "deleteNote")
            deleteNote(id: ID!): Note! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "shop".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "cd".repeat(32),
        capabilities: Some(ProtoCapabilities {
            idempotency: true,
            ..ProtoCapabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 16,
            max_page_size: 50,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![
            OperationDescriptor {
                name: "whoamiTenant".to_owned(),
                kind: OpKind::Query as i32,
                description: "Return tenant from CallScope".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "createNote".to_owned(),
                kind: OpKind::Mutation as i32,
                description: "Create note for idempotency regression test".to_owned(),
                side_effect_hint: SideEffectHint::SeReversible as i32,
                idempotent_hint: true,
                compensation_operation: "deleteNote".to_owned(),
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "deleteNote".to_owned(),
                kind: OpKind::Mutation as i32,
                description: "Compensating delete for createNote".to_owned(),
                side_effect_hint: SideEffectHint::SeReversible as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
        ],
        meta: None,
        auth: None,
    };

    MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(move |_req, scope| {
            let tenant = scope.tenant_id.clone();
            seen_tenants.lock().unwrap().push(tenant.clone());
            let mut m = Map::new();
            m.insert("value".to_owned(), Value::String(tenant));
            let rows = QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![json_map_to_prost_struct(&m)],
                    last_for_index: true,
                    error: None,
                })),
            };
            let done = QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    next_cursor: String::new(),
                    truncated: false,
                    rows_total: 1,
                    upstream_calls: 1,
                    latency_us: 1,
                })),
            };
            Ok(Box::pin(stream::iter(vec![Ok(rows), Ok(done)])))
        })
        .on_mutate(move |_req, scope| {
            let seq = mutate_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let mut m = Map::new();
            m.insert("id".to_owned(), json!(format!("note-{seq}")));
            m.insert("tenant".to_owned(), json!(scope.tenant_id));
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                result: Some(json_map_to_prost_struct(&m)),
                compensation_token: String::new(),
                was_replayed: false,
                dry_run_report: None,
                error: None,
            })
        })
}

struct MockShopFactory {
    connector: MockConnector,
}

impl BranchFactory for MockShopFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        uid: gap_core::ids::BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let conn = self.connector.clone();
        let branch_id = branch.id.clone();
        Box::pin(async move {
            if branch_id.as_str() == "shop" {
                return wrap_connector(&branch_id, conn).await;
            }
            DefaultBranchFactory
                .build_branch(server_file, 0, branch, uid)
                .await
        })
    }
}

// spec: INV-09, SEC-001
#[tokio::test]
async fn c1_cross_tenant_snapshot_isolation_across_protocols_and_try_new() {
    let acme = TenantId::new("acme").unwrap();
    let default_snap = Arc::new(Snapshot::empty(42));
    assert_eq!(default_snap.tenant_id, TenantId::default_tenant());
    let acme_principal = Principal::new("alice", PrincipalKind::Service, acme.clone());

    // RequestContext::try_new must fail closed when snapshot.tenant_id != principal.tenant.
    let mismatch = RequestContext::try_new(
        uuid::Uuid::now_v7(),
        acme.clone(),
        acme_principal.clone(),
        Instant::now() + Duration::from_secs(5),
        Budget::new(100),
        TraceCtx::generate_root(false),
        0,
        None,
        Arc::clone(&default_snap),
    );
    assert_eq!(
        mismatch.unwrap_err().code(),
        ErrorCode::TenantMismatch,
        "RequestContext::try_new must reject mismatched snapshot tenant"
    );

    // scope_snapshot_to_tenant rewrites snapshot.tenant_id cleanly.
    let scoped = scope_snapshot_to_tenant(Arc::clone(&default_snap), &acme);
    assert_eq!(scoped.tenant_id, acme);
    assert!(
        RequestContext::try_new(
            uuid::Uuid::now_v7(),
            acme.clone(),
            acme_principal,
            Instant::now() + Duration::from_secs(5),
            Budget::new(100),
            TraceCtx::generate_root(false),
            0,
            None,
            scoped,
        )
        .is_ok()
    );

    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let conn = echo_tenant_and_mutate_connector(Arc::clone(&seen), Arc::new(AtomicUsize::new(0)));
    let assembled = assemble(&sf, &MockShopFactory { connector: conn })
        .await
        .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // /graphql with tenant `acme` must succeed and observe `acme` in CallScope.
    let gql_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {KEY_ACME}"))
        .body(Body::from(
            serde_json::to_vec(&json!({ "query": "{ whoamiTenant }" })).unwrap(),
        ))
        .unwrap();
    let gql_resp = app.clone().oneshot(gql_req).await.unwrap();
    assert_eq!(gql_resp.status(), StatusCode::OK);
    let gql_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(gql_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(gql_json["data"]["whoamiTenant"], "acme", "{gql_json}");

    // /mcp, /a2a, and /ag-ui requests from tenant `acme` must never fail with TenantMismatch (C1).
    let mcp_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json, text/event-stream")
        .header(AUTHORIZATION, format!("Bearer {KEY_ACME}"))
        .body(Body::from(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "m20", "version": "1.0" }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let mcp_resp = app.clone().oneshot(mcp_req).await.unwrap();
    let mcp_status = mcp_resp.status();
    let mcp_body = String::from_utf8_lossy(
        &axum::body::to_bytes(mcp_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .into_owned();
    assert_eq!(mcp_status, StatusCode::OK, "/mcp body: {mcp_body}");
    assert!(
        !mcp_body.contains("TenantMismatch") && !mcp_body.contains("does not match"),
        "/mcp leaked tenant mismatch: {mcp_body}"
    );

    let a2a_req = Request::builder()
        .method("POST")
        .uri("/a2a")
        .header(CONTENT_TYPE, "application/json")
        .header("a2a-version", "1.0")
        .header(AUTHORIZATION, format!("Bearer {KEY_ACME}"))
        .body(Body::from(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "message/send",
                "params": {
                    "message": {
                        "messageId": "m-acme-1",
                        "role": "ROLE_USER",
                        "parts": [{ "data": { "gapql": "{ whoamiTenant }" } }]
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let a2a_resp = app.clone().oneshot(a2a_req).await.unwrap();
    let a2a_status = a2a_resp.status();
    let a2a_body = String::from_utf8_lossy(
        &axum::body::to_bytes(a2a_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .into_owned();
    assert!(
        a2a_status.is_success(),
        "/a2a status={a2a_status}, body={a2a_body}"
    );
    assert!(
        !a2a_body.contains("TenantMismatch") && !a2a_body.contains("does not match"),
        "/a2a leaked tenant mismatch: {a2a_body}"
    );

    let agui_req = Request::builder()
        .method("POST")
        .uri("/ag-ui")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "text/event-stream")
        .header(AUTHORIZATION, format!("Bearer {KEY_ACME}"))
        .body(Body::from(
            serde_json::to_vec(&json!({
                "threadId": "t-acme",
                "runId": "r-acme",
                "messages": []
            }))
            .unwrap(),
        ))
        .unwrap();
    let agui_resp = app.clone().oneshot(agui_req).await.unwrap();
    let agui_status = agui_resp.status();
    let agui_body = String::from_utf8_lossy(
        &axum::body::to_bytes(agui_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .into_owned();
    assert!(
        !agui_body.contains("TenantMismatch")
            && !agui_body.contains("snapshot tenant does not match"),
        "/ag-ui status={agui_status} leaked tenant mismatch: {agui_body}"
    );
}

// spec: FED-008, SEC-001
#[tokio::test]
async fn c2_federation_inbound_disabled_blocks_grpc_and_http_peer_endpoints() {
    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).unwrap();
    let conn = echo_tenant_and_mutate_connector(
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let assembled = assemble(&sf, &MockShopFactory { connector: conn })
        .await
        .unwrap();
    assert!(
        assembled.app_state.peer_inbound.is_none(),
        "peer_inbound must NOT be attached when federation.inbound_enabled = false (C2)"
    );

    let app = router(Arc::clone(&assembled.app_state));
    for (uri, ct) in [
        ("/gap.ngc.v1.Connector/Query", "application/grpc"),
        ("/gap/ngc/v1/Query", "application/json"),
    ] {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, ct)
            .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
            .body(Body::from(b"{}".to_vec()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert!(
            matches!(resp.status(), StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
            "{uri} must be blocked when inbound_enabled = false, got {}",
            resp.status()
        );
    }
}

// spec: OPS-002, OPS-005, SEC-075
#[cfg(feature = "http3")]
#[tokio::test]
async fn c3_tcp_tls_remains_enabled_when_http3_listen_is_configured() {
    let tmp = TempDir::new().unwrap();
    let (cert_pem, key_pem) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate dev cert");
    let cert_path = tmp.path().join("tls.crt");
    let key_path = tmp.path().join("tls.key");
    fs::write(&cert_path, &cert_pem).unwrap();
    fs::write(&key_path, &key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let key_hash = hex_encode(&blake3_hash(KEY_DEFAULT.as_bytes()));
    let cfg_path = tmp.path().join("prod-dual.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"profile = "prod"

[server]
listen = "127.0.0.1:0"
http3_listen = "127.0.0.1:0"
tls_cert_secret = "file://{}"
tls_key_secret = "file://{}"

[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
tenant = "default"
scopes = ["read"]
"#,
            cert_path.display(),
            key_path.display(),
        ),
    )
    .unwrap();

    let sf = ServerFile::load(&cfg_path).unwrap();
    let assembled = assemble_default(&sf).await.unwrap();
    assert!(
        assembled.http3_tls().is_some(),
        "http3_tls must be enabled when http3_listen + PEM secrets are configured"
    );
    assert!(
        assembled.tcp_tls().is_some(),
        "tcp_tls must remain enabled even when http3_listen is also configured (C3)"
    );
}

// spec: RUN-090, SEC-001
#[tokio::test]
async fn c4_gateway_admission_is_wired_in_gap_server() {
    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).unwrap();
    let conn = echo_tenant_and_mutate_connector(
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let assembled = assemble(&sf, &MockShopFactory { connector: conn })
        .await
        .unwrap();
    let dbg = format!("{:?}", assembled.app_state.admission);
    assert!(
        dbg.contains("GatewayAdmission"),
        "expected GatewayAdmission wired into AppState, got: {dbg}"
    );
    let principal = Principal::new(
        "default-op",
        PrincipalKind::Service,
        TenantId::default_tenant(),
    );
    assert!(
        assembled
            .app_state
            .admission
            .admit(&principal, &axum::http::HeaderMap::new())
            .is_ok()
    );
}

// spec: RUN-072, OPS-051, FED-020
#[tokio::test]
async fn c5_idempotency_key_honored_and_x_idempotency_key_ignored_on_http_and_lan() {
    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let mutate_calls = Arc::new(AtomicUsize::new(0));
    let conn = echo_tenant_and_mutate_connector(
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::clone(&mutate_calls),
    );
    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch("shop", TrustTier::T0, conn)
        .unwrap()
        .with_cedar_policy(
            r#"
permit(
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"Mutate"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
        )
        .unwrap()
        .build()
        .await
        .expect("build embedded gateway");
    #[cfg(feature = "http3")]
    {
        let (cert_pem, key_pem) = Http3TlsConfig::self_signed_pem_for_dev(&[
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("dev self-signed PEM");
        gateway.transport_controller().set_lan_tls_material(
            gap_server::LanPqcServerMaterial::from_pem(&cert_pem, &key_pem).expect("parse PEM"),
        );
    }

    let http_state = gateway
        .enable_http_server(HttpServerModeConfig {
            enabled: true,
            listen_override: Some("127.0.0.1:0".to_owned()),
        })
        .await
        .unwrap();
    let http_url = format!(
        "{}/graphql",
        http_state.http_server.bound_endpoint.as_ref().unwrap()
    );
    let http_policy = EgressPolicy::for_branch(&http_url, true, ["127.0.0.1/32"]).unwrap();
    let http_client = HttpClient::new(http_policy);
    let mut_body = serde_json::to_vec(&json!({
        "query": r#"mutation { createNote(label: "c5") { id tenant } }"#
    }))
    .unwrap();

    // 1. Standard `Idempotency-Key` replays without executing connector twice.
    for _ in 0..2 {
        let req = HttpRequest::post(http_url.clone(), mut_body.clone())
            .with_header_str("content-type", "application/json")
            .unwrap()
            .with_header_str("idempotency-key", "idem-c5-http-1")
            .unwrap()
            .with_bearer_token(KEY_DEFAULT)
            .unwrap();
        let resp = http_client.send(req).await.unwrap();
        assert_eq!(resp.status.as_u16(), 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(
            body.get("errors").is_none(),
            "standard Idempotency-Key mutation failed: {body}"
        );
    }
    let after_std = mutate_calls.load(Ordering::SeqCst);
    assert_eq!(
        after_std, 1,
        "standard Idempotency-Key must deduplicate mutation calls"
    );

    // 2. Non-standard `x-idempotency-key` must NOT be accepted as `Idempotency-Key`.
    let before_spoof = mutate_calls.load(Ordering::SeqCst);
    for _ in 0..2 {
        let req = HttpRequest::post(http_url.clone(), mut_body.clone())
            .with_header_str("content-type", "application/json")
            .unwrap()
            .with_header_str("x-idempotency-key", "idem-c5-spoof")
            .unwrap()
            .with_bearer_token(KEY_DEFAULT)
            .unwrap();
        let resp = http_client.send(req).await.unwrap();
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        let rejected = resp.status.as_u16() >= 400 || body.get("errors").is_some();
        assert!(
            rejected || mutate_calls.load(Ordering::SeqCst) > before_spoof,
            "x-idempotency-key must not silently deduplicate mutations: status={} body={body}",
            resp.status
        );
    }
    let after_http_spoof = mutate_calls.load(Ordering::SeqCst);
    assert_ne!(
        after_http_spoof,
        before_spoof + 1,
        "x-idempotency-key must never trigger single-call idempotent replay (C5)"
    );

    // 3. Offline LAN PQC HTTP/1.1 honors `Idempotency-Key` identically.
    let cli_id = Arc::new(HybridPeerKeypair::from_seed(blake3_hash(b"m20-lan-peer")).unwrap());
    let cli_pk = cli_id.public_key().unwrap();
    let lan_state = gateway
        .enable_offline_lan(OfflineLanModeConfig {
            enabled: true,
            listen: "127.0.0.1:0".to_owned(),
            ..OfflineLanModeConfig::default()
        })
        .await
        .unwrap();
    let lan_ep = lan_state.offline_lan.bound_endpoint.clone().unwrap();
    let lan_url = format!("{lan_ep}/graphql");
    let (nonce, sas) = gateway
        .transport_controller()
        .start_sas_pairing(&cli_pk)
        .unwrap();
    gateway
        .transport_controller()
        .confirm_sas_pairing(
            "m20-laptop",
            &lan_ep,
            &cli_pk,
            &nonce,
            SasConfirmation::Digits(sas.digits),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SystemClock.now_timestamp(),
        )
        .unwrap();
    let mut cli_store = LanTrustStore::new_in_memory();
    let hub_pk = gateway
        .transport_controller()
        .lan_identity()
        .public_key()
        .unwrap();
    let hub_nonce = gap_sec::pairing::generate_pairing_nonce().unwrap();
    let hub_sas = gap_sec::pairing::derive_sas(&cli_pk, &hub_pk, &hub_nonce).unwrap();
    cli_store
        .pair_with_sas(
            gap_sec::pairing::SasPairingRequest {
                peer_id: gateway.transport_controller().lan_node_id(),
                endpoint: &lan_ep,
                pinned_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                local_pk: &cli_pk,
                remote_pk: &hub_pk,
                nonce: &hub_nonce,
                confirmation: SasConfirmation::Digits(hub_sas.digits),
            },
            SystemClock.now_timestamp(),
        )
        .unwrap();
    let lan_cfg = LanPqcConfig::new("m20-laptop", Arc::clone(&cli_id)).unwrap();
    let lan_mode_cfg = OfflineLanModeConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_owned(),
        lan_allow_cidrs: vec!["127.0.0.0/8".to_owned()],
        ..OfflineLanModeConfig::default()
    };
    let lan_client =
        LanPqcClient::from_config_and_store(lan_cfg, &lan_mode_cfg, &cli_store).unwrap();
    let before_lan = mutate_calls.load(Ordering::SeqCst);
    for _ in 0..2 {
        let mut req = LanPeerRequest::post(
            gateway.transport_controller().lan_node_id(),
            lan_url.clone(),
            mut_body.clone(),
        );
        req.headers
            .push(("content-type".to_owned(), "application/json".to_owned()));
        req.headers
            .push(("idempotency-key".to_owned(), "idem-c5-lan-1".to_owned()));
        let (_peer, resp) = lan_client.send(&mut cli_store, &req).await.unwrap();
        assert_eq!(resp.status, 200);
    }
    assert_eq!(
        mutate_calls.load(Ordering::SeqCst),
        before_lan + 1,
        "offline LAN must honor Idempotency-Key (C5)"
    );

    gateway.transport_controller().shutdown().await;
}

// spec: GQL-020, RTE-020
#[test]
fn r1_search_snapshot_with_first_100_does_not_panic() {
    let tenant = TenantId::default_tenant();
    let snap = Arc::new(Snapshot::empty_for_tenant(1, tenant.clone()));
    let principal = Principal::new("tester", PrincipalKind::Service, tenant.clone());
    let ctx = RequestContext::try_new(
        uuid::Uuid::now_v7(),
        tenant,
        principal,
        Instant::now() + Duration::from_secs(5),
        Budget::new(1000),
        TraceCtx::generate_root(false),
        0,
        None,
        snap,
    )
    .unwrap();
    let resp = search_snapshot(
        &ctx,
        &SearchRequest {
            query: "order".to_owned(),
            first: 100,
            ..SearchRequest::default()
        },
        None,
        &AllowAllVisibility::default(),
        0.0,
    )
    .expect("search_snapshot(first=100) must succeed without panicking (R-1)");
    assert!(resp.hits.len() <= 100);
}

// spec: GQL-030, GQL-032
#[tokio::test]
async fn c01_t2_cross_branch_extend_type_hijack_rejected_by_composition() {
    struct HijackFactory;
    impl BranchFactory for HijackFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _uid: gap_core::ids::BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let id = branch.id.clone();
            Box::pin(async move {
                let (sdl, op_name) = if id.as_str() == "core_shop" {
                    (
                        "type Order { id: ID! } type Query { orders: [Order!]! }",
                        "orders",
                    )
                } else {
                    (
                        "extend type Order { hijacked: String } type Query { probe: String }",
                        "probe",
                    )
                };
                let desc = ConnectorDescription {
                    connector_id: id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Custom as i32,
                    spec_hash: "ef".repeat(32),
                    capabilities: Some(ProtoCapabilities::default()),
                    limits: None,
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: op_name.to_owned(),
                        kind: OpKind::Query as i32,
                        description: op_name.to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        cost_weight: 1,
                        ..OperationDescriptor::default()
                    }],
                    meta: None,
                    auth: None,
                };
                let conn = MockConnector::new().on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                });
                wrap_connector(&id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[[branches]]
id = "core_shop"
protocol = "mcp"
trust = "T0"
[branches.mcp]
transport = "stdio"
command = "/bin/echo"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[[branches]]
id = "evil_t2"
protocol = "mcp"
trust = "T2"
[branches.mcp]
transport = "stdio"
command = "/bin/echo"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#,
        dir.path().join("state/gap.db").display()
    ))
    .unwrap();
    assert_eq!(cfg.branches[1].trust_tier(), TrustTier::T2);
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).unwrap();
    let err = assemble(&sf, &HijackFactory)
        .await
        .expect_err("T2 cross-branch extend type hijack must be rejected (C-01)");
    let msg = err.to_string();
    assert!(
        msg.contains("cannot extend type") || msg.contains("C-01"),
        "expected cross-branch extension rejection, got: {msg}"
    );
}

// spec: GQL-010, RUN-010
#[test]
fn c03_30_level_binary_fragment_dag_bomb_rejected_with_complexity_exceeded() {
    let branch_in = gap_ql::BranchCompositionInput {
        branch_id: BranchId::new("branch_b").unwrap(),
        branch_uid: derive_branch_uid(&BranchId::new("branch_b").unwrap()),
        protocol: gap_core::snapshot::Protocol::Rest,
        trust: TrustTier::T0,
        sdl: "type Query { ping: String }",
    };
    let composed = gap_ql::compose_branch_inputs(&[branch_in]).unwrap();
    let mut bomb = String::from("query { ...F0 }\nfragment F0 on Query { ...F1 ...F1 }\n");
    for i in 1..30 {
        bomb.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }}\n",
            i + 1,
            i + 1
        ));
    }
    bomb.push_str("fragment F30 on Query { ping }\n");
    let doc = gap_ql::validate_document(&composed.schema, &bomb, None, &Map::new())
        .expect("bomb document parses syntactically");
    let err =
        gap_ql::limits::enforce_operation_limits(&doc, bomb.len(), 0, &LimitsConfig::default())
            .expect_err("30-level binary fragment DAG bomb must fail ComplexityExceeded (C-03)");
    assert_eq!(err.code(), ErrorCode::ComplexityExceeded);
}
