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
                    capabilities: Some(ProtoCapabilities {
                        foreach_batch: true,
                        ..ProtoCapabilities::default()
                    }),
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

#[test]
fn r7_undefined_fragment_and_embedded_submittask_gapql_bombs_rejected() {
    let mut undef = String::from("query { ...F0 }\nfragment F0 on Query { ...F1 ...F1 }\n");
    for i in 1..25 {
        undef.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }}\n",
            i + 1,
            i + 1
        ));
    }
    undef.push_str("fragment F25 on Query { ...DoesNotExist }\n");
    let err = gap_ql::check_raw_gapql_pre_validation_limits(&undef, 0, &LimitsConfig::default())
        .expect_err("undefined-fragment DAG bomb must fail ComplexityExceeded");
    assert_eq!(err.code(), ErrorCode::ComplexityExceeded);

    let escaped = serde_json::to_string(&undef).unwrap();
    let outer = format!(
        "mutation {{ gap {{ submitTask(input: {{ steps: [{{ id: \"s1\", gapql: {escaped} }}] }}) {{ id }} }} }}"
    );
    let err_outer =
        gap_ql::check_raw_gapql_pre_validation_limits(&outer, 0, &LimitsConfig::default())
            .expect_err("embedded submitTask gapql bomb must fail ComplexityExceeded");
    assert_eq!(err_outer.code(), ErrorCode::ComplexityExceeded);
}

#[tokio::test]
async fn r8_skip_directive_polymorphic_authz_submittask_op_and_var_default_hardening() {
    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let sdl = r#"
        type SecretBox { secret: String! }
        interface Node { id: ID! }
        type SafeNode implements Node { id: ID! }
        type SecretNode implements Node { id: ID! }
        type Query {
            ping: String! @cost(weight: 1)
            secretSecret: SecretBox! @cost(weight: 1)
            node: Node! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "shop".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "ab".repeat(32),
        capabilities: Some(ProtoCapabilities {
            foreach_batch: true,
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
                name: "ping".to_owned(),
                kind: OpKind::Query as i32,
                description: "ping".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "secretSecret".to_owned(),
                kind: OpKind::Query as i32,
                description: "forbidden secret".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "node".to_owned(),
                kind: OpKind::Query as i32,
                description: "poly node".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
        ],
        meta: None,
        auth: None,
    };
    let conn = MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(move |req, _scope| {
            let mut m = Map::new();
            if req.operation.ends_with("secretSecret") {
                m.insert(
                    "secret".to_owned(),
                    Value::String("TOP_SECRET_LEAKED".to_owned()),
                );
            } else if req.operation.ends_with("node") {
                m.insert(
                    "__typename".to_owned(),
                    Value::String("shop_SecretNode".to_owned()),
                );
                m.insert("id".to_owned(), Value::String("n1".to_owned()));
            } else {
                m.insert("value".to_owned(), Value::String("pong".to_owned()));
            }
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
        });

    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch("shop", TrustTier::T0, conn)
        .unwrap()
        .with_cedar_policy(
            r#"
permit(
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
};
forbid(principal, action == Action::"Execute", resource) when {
    resource has id && resource.id like "*secretSecret*"
};
forbid(principal, action == Action::"Execute", resource) when {
    resource has id && resource.id == "shop_SecretNode.id"
};
"#,
        )
        .unwrap()
        .build()
        .await
        .expect("build embedded gateway");
    let app = gateway.router();

    let post_gql = |query: &str| {
        let app_c = app.clone();
        let body = json!({ "query": query }).to_string();
        async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/graphql")
                        .header(CONTENT_TYPE, "application/json")
                        .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            (status, val)
        }
    };

    // 1. `[CRITICAL-R7-1]`: @skip(if: true) and @include(if: false) must NOT poison visited_frags.
    for (label, q) in [
        (
            "skip_true_before_active",
            "query { ...F @skip(if: true) ...F } fragment F on Query { secretSecret { secret } }",
        ),
        (
            "include_false_before_active",
            "query { ...F @include(if: false) ...F } fragment F on Query { secretSecret { secret } }",
        ),
    ] {
        let (st, v) = post_gql(q).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {v}");
        assert_eq!(
            v["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "{label}: {v}"
        );
    }

    // 2. `[CRITICAL-R7-1]` polymorphic sibling inline fragments sharing response path prefix.
    let (st_poly, v_poly) = post_gql(
        "query { node { ... on shop_SafeNode { ...N } ... on shop_SecretNode { ...N } } } fragment N on shop_Node { id }",
    )
    .await;
    assert_eq!(st_poly, StatusCode::FORBIDDEN, "poly sibling: {v_poly}");
    assert_eq!(
        v_poly["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "{v_poly}"
    );

    // 3. `[HIGH-R7-1]`: submitTask with `operation:` step must complete cleanly (not GAP_PARSE_ERROR).
    let (st_op, v_op) = post_gql(
        r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s1", operation: "shop.ping" }] }) { id state error { code message } steps { id state error { code message } } } } }"#,
    )
    .await;
    assert_eq!(st_op, StatusCode::OK, "submitTask op: {v_op}");
    assert_eq!(
        v_op["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "submitTask op must complete: {v_op}"
    );

    // 4. `VariableDefinition.default_value` bomb rejected with GAP_COMPLEXITY_EXCEEDED.
    let mut bomb = String::from("query { ...F0 }\nfragment F0 on Query { ...F1 ...F1 }\n");
    for i in 1..20 {
        bomb.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }}\n",
            i + 1,
            i + 1
        ));
    }
    bomb.push_str("fragment F20 on Query { ping }\n");
    let escaped_bomb = serde_json::to_string(&bomb).unwrap();
    let q_def_var = format!(
        "query Q($d: String = {escaped_bomb}) {{ gap {{ explain(document: $d) {{ estimatedCost }} }} }}"
    );
    let (_st_def, v_def) = post_gql(&q_def_var).await;
    assert_eq!(
        v_def["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "VariableDefinition.default_value bomb must fail ComplexityExceeded: {v_def}"
    );
}

#[tokio::test]
async fn r9_cyclic_fragment_on_agui_and_mcp_and_depth4_explain_var_rejected() {
    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let conn = echo_tenant_and_mutate_connector(
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch("shop", TrustTier::T0, conn)
        .unwrap()
        .with_cedar_policy(
            r#"
permit(
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"Mutate", Action::"SubmitTask"],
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
    let app = gateway.router();

    let cyc_q = "query { ...F } fragment F on Query { ping { ...F } }";
    let cyc_m = "mutation { ...F } fragment F on Mutation { safeMut { ...F } }";

    // 1. POST /ag-ui cyclic query must terminate without stack overflow.
    let agui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ag-ui")
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "text/event-stream")
                .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                .body(Body::from(
                    json!({
                        "threadId": "r9-t",
                        "runId": "r9-r",
                        "forwardedProps": { "gapql": { "query": cyc_q } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let agui_txt = String::from_utf8_lossy(
        &axum::body::to_bytes(agui_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .into_owned();
    assert!(
        agui_txt.contains("RUN_ERROR") || agui_txt.contains("error"),
        "ag-ui cyclic query must report error safely: {agui_txt}"
    );

    // 2. POST /mcp cyclic query & mutation must terminate without stack overflow.
    for (tool, field_key, doc) in [
        ("gap_query", "query", cyc_q),
        ("gap_mutate", "query", cyc_m),
    ] {
        let mcp_body = json!({
            "jsonrpc": "2.0",
            "id": format!("r9-{tool}"),
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": { field_key: doc },
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
            }
        });
        let mcp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json, text/event-stream")
                    .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                    .header("MCP-Protocol-Version", "2026-07-28")
                    .header("Mcp-Method", "tools/call")
                    .header("Mcp-Name", tool)
                    .body(Body::from(mcp_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let mcp_txt = String::from_utf8_lossy(
            &axum::body::to_bytes(mcp_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(
            mcp_txt.contains("isError") || mcp_txt.contains("error") || mcp_txt.contains("GAP_"),
            "mcp {tool} cyclic must fail safely: {mcp_txt}"
        );
    }

    // 3. `execute_explain` with 4-layer nested `gapql` (`1 + 4 = 5 > 4`) hits GAP_DEPTH_EXCEEDED.
    let mut depth4 = String::from("{ ping }");
    for _ in 0..4 {
        let escaped = serde_json::to_string(&depth4).unwrap();
        depth4 = format!(
            "mutation {{ gap {{ submitTask(input: {{ steps: [{{ id: \"s1\", gapql: {escaped} }}] }}) {{ id }} }} }}"
        );
    }
    let exp_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/graphql")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                .body(Body::from(
                    json!({
                        "query": "query($d: String!) { gap { explain(document: $d) { estimatedCost } } }",
                        "variables": { "d": depth4 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let exp_v: Value = serde_json::from_slice(
        &axum::body::to_bytes(exp_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        exp_v["errors"][0]["extensions"]["code"], "GAP_DEPTH_EXCEEDED",
        "explain(document: $d) depth 4 must trip GAP_DEPTH_EXCEEDED: {exp_v}"
    );
}

#[tokio::test]
async fn r10_agui_embed_depth_and_vars_and_submittask_explain_var_depth_and_foreach_persisted() {
    let dir = TempDir::new().unwrap();
    let cfg = GapConfig::from_toml_str(&base_config_toml(&dir.path().join("state/gap.db"), false))
        .unwrap();
    let conn = echo_tenant_and_mutate_connector(
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch("shop", TrustTier::T0, conn)
        .unwrap()
        .with_cedar_policy(
            r#"
permit(
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"Mutate", Action::"SubmitTask"],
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
    let app = gateway.router();

    let mut bomb20 = String::from("query { ...F0 }\nfragment F0 on Query { ...F1 ...F1 }\n");
    for i in 1..20 {
        bomb20.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }}\n",
            i + 1,
            i + 1
        ));
    }
    bomb20.push_str("fragment F20 on Query { __typename }\n");

    let mut exp2 = String::from("{ __typename }");
    for _ in 0..2 {
        let escaped = serde_json::to_string(&exp2).unwrap();
        exp2 = format!("query {{ gap {{ explain(document: {escaped}) {{ estimatedCost }} }} }}");
    }
    let mut exp3 = String::from("{ __typename }");
    for _ in 0..3 {
        let escaped = serde_json::to_string(&exp3).unwrap();
        exp3 = format!("query {{ gap {{ explain(document: {escaped}) {{ estimatedCost }} }} }}");
    }
    let mut exp4 = String::from("{ __typename }");
    for _ in 0..4 {
        let escaped = serde_json::to_string(&exp4).unwrap();
        exp4 = format!("query {{ gap {{ explain(document: {escaped}) {{ estimatedCost }} }} }}");
    }
    let mut sub4 = String::from("{ __typename }");
    for _ in 0..4 {
        let escaped = serde_json::to_string(&sub4).unwrap();
        sub4 = format!(
            "mutation {{ gap {{ submitTask(input: {{ steps: [{{ id: \"s1\", gapql: {escaped} }}] }}) {{ id }} }} }}"
        );
    }

    // 1. POST /ag-ui `exp4`, `variables["gapql"] = bomb20`, and `variables["gapql"] = sub4`.
    for (label, gapql_obj, expected_code) in [
        ("agui_exp4", json!({ "query": exp4 }), "DepthExceeded"),
        (
            "agui_vars_bomb20",
            json!({ "query": "{ __typename }", "variables": { "gapql": bomb20 } }),
            "ComplexityExceeded",
        ),
        (
            "agui_vars_sub4",
            json!({ "query": "{ __typename }", "variables": { "gapql": sub4 } }),
            "DepthExceeded",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/ag-ui")
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "text/event-stream")
                    .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                    .body(Body::from(
                        json!({
                            "threadId": format!("r10-{label}"),
                            "runId": format!("r10-{label}"),
                            "forwardedProps": { "gapql": gapql_obj }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let txt = String::from_utf8_lossy(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(
            txt.contains("RUN_ERROR") && txt.contains(expected_code),
            "{label}: expected RUN_ERROR {expected_code}, got: {txt}"
        );
    }

    // 2. POST /graphql `submitTask` calling `explain(document: $x)` with `$v = { x: exp3 }` -> GAP_DEPTH_EXCEEDED,
    // while `$v = { x: exp2 }` passes depth check.
    let step_q = "query($x: String!) { gap { explain(document: $x) { estimatedCost } } }";
    let step_outer = format!(
        "mutation($v: JSON!) {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: \"s1\", gapql: {}, variables: $v }}] }}) {{ id state error {{ code message }} }} }} }}",
        serde_json::to_string(step_q).unwrap()
    );
    let r_exp3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/graphql")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                .body(Body::from(
                    json!({
                        "query": step_outer,
                        "variables": { "v": { "x": exp3 } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let v_exp3: Value = serde_json::from_slice(
        &axum::body::to_bytes(r_exp3.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        v_exp3["errors"][0]["extensions"]["code"], "GAP_DEPTH_EXCEEDED",
        "submitTask(explain($x=exp3)) must fail GAP_DEPTH_EXCEEDED: {v_exp3}"
    );

    let r_exp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/graphql")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                .body(Body::from(
                    json!({
                        "query": step_outer,
                        "variables": { "v": { "x": exp2 } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let v_exp2_txt = String::from_utf8_lossy(
        &axum::body::to_bytes(r_exp2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .into_owned();
    assert!(
        !v_exp2_txt.contains("GAP_DEPTH_EXCEEDED"),
        "submitTask(explain($x=exp2)) must pass depth check: {v_exp2_txt}"
    );
}

#[tokio::test]
async fn r11_hardening_regressions() {
    let dir = TempDir::new().unwrap();
    let toml_path = dir.path().join("gap_r11.toml");
    fs::write(
        &toml_path,
        base_config_toml(&dir.path().join("state/gap.db"), false),
    )
    .unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();

    let mut bomb20 = String::from("query { ...F0 }\nfragment F0 on Query { ...F1 ...F1 }\n");
    for i in 1..20 {
        bomb20.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }}\n",
            i + 1,
            i + 1
        ));
    }
    bomb20.push_str("fragment F20 on Query { __typename }\n");

    let mut exp3 = String::from("{ __typename }");
    for _ in 0..3 {
        let escaped = serde_json::to_string(&exp3).unwrap();
        exp3 = format!("query {{ gap {{ explain(document: {escaped}) {{ estimatedCost }} }} }}");
    }
    let mut exp4 = String::from("{ __typename }");
    for _ in 0..4 {
        let escaped = serde_json::to_string(&exp4).unwrap();
        exp4 = format!("query {{ gap {{ explain(document: {escaped}) {{ estimatedCost }} }} }}");
    }

    let step_explain_q = "query($x: String!) { gap { explain(document: $x) { estimatedCost } } }";
    let step_gapql_plain_q = "query($gapql: String!) { echoParam(gapql: $gapql) }";
    let step_gapql_explain_q =
        "query($gapql: String!) { gap { explain(document: $gapql) { estimatedCost } } }";

    let mut store = gap_ql::InMemoryPersistedStore::new();
    let pid_bomb = store.register(&bomb20).as_str().to_owned();
    let pid_exp = store.register(step_explain_q).as_str().to_owned();
    let pid_typename = store.register("{ __typename }").as_str().to_owned();

    let bomb20_c = bomb20.clone();
    let sdl = r#"
        type Query {
            whoamiTenant: String! @cost(weight: 1)
            echoParam(gapql: String!): String! @cost(weight: 1)
            getPairs(bad: Boolean!): [String!]! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "shop".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "ef".repeat(32),
        capabilities: Some(ProtoCapabilities {
            foreach_batch: true,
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
                description: "tenant".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "echoParam".to_owned(),
                kind: OpKind::Query as i32,
                description: "echo gapql arg as plain string".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "getPairs".to_owned(),
                kind: OpKind::Query as i32,
                description: "return pair of strings for FOREACH_ITEM".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
        ],
        meta: None,
        auth: None,
    };
    let conn = MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(move |req, scope| {
            let args_map = req
                .arguments
                .as_ref()
                .and_then(|s| gap_ngc_sdk::error::prost_struct_to_json_map_strict(s).ok())
                .unwrap_or_default();
            if req.operation.ends_with("echoParam") && !req.foreach.is_empty() {
                let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
                for (idx, vs) in req.foreach.iter().enumerate() {
                    let echoed = vs
                        .values
                        .as_ref()
                        .and_then(|s| gap_ngc_sdk::error::prost_struct_to_json_map_strict(s).ok())
                        .and_then(|map| map.get("gapql").and_then(Value::as_str).map(str::to_owned))
                        .unwrap_or_default();
                    let mut m = Map::new();
                    m.insert("value".to_owned(), Value::String(echoed));
                    chunks.push(Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: idx as u32,
                            rows: vec![json_map_to_prost_struct(&m)],
                            last_for_index: true,
                            error: None,
                        })),
                    }));
                }
                chunks.push(Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor: String::new(),
                        truncated: false,
                        rows_total: req.foreach.len() as u64,
                        upstream_calls: 1,
                        latency_us: 1,
                    })),
                }));
                return Ok(Box::pin(stream::iter(chunks)));
            }
            let rows_vec = if req.operation.ends_with("echoParam") {
                let echoed = args_map
                    .get("gapql")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let mut m = Map::new();
                m.insert("value".to_owned(), Value::String(echoed));
                vec![json_map_to_prost_struct(&m)]
            } else if req.operation.ends_with("getPairs") {
                let bad = args_map
                    .get("bad")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let items = if bad {
                    vec!["{ __typename }".to_owned(), bomb20_c.clone()]
                } else {
                    vec!["plain text one".to_owned(), "plain text two".to_owned()]
                };
                items
                    .into_iter()
                    .map(|s| {
                        let mut m = Map::new();
                        m.insert("value".to_owned(), Value::String(s));
                        json_map_to_prost_struct(&m)
                    })
                    .collect()
            } else {
                let mut m = Map::new();
                m.insert("value".to_owned(), Value::String(scope.tenant_id));
                vec![json_map_to_prost_struct(&m)]
            };
            let rows_total = rows_vec.len() as u64;
            let rows = QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: rows_vec,
                    last_for_index: true,
                    error: None,
                })),
            };
            let done = QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    next_cursor: String::new(),
                    truncated: false,
                    rows_total,
                    upstream_calls: 1,
                    latency_us: 1,
                })),
            };
            Ok(Box::pin(stream::iter(vec![Ok(rows), Ok(done)])))
        });

    // Policy-OFF assembled gateway with real InMemoryPersistedStore.
    let assembled = gap_server::assemble::assemble_with_persisted_store(
        &sf,
        &MockShopFactory { connector: conn },
        Arc::new(store),
    )
    .await
    .expect("assemble policy-off gateway with persisted store");
    let app = router(Arc::clone(&assembled.app_state));

    let post_json = |payload: Value| {
        let app_c = app.clone();
        async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/graphql")
                        .header(CONTENT_TYPE, "application/json")
                        .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, val)
        }
    };

    // [H-01]: `submitTask(gapql: $q, variables: $v)` & `explain(document: $q, variables: $v)`
    for (label, payload, expected_code) in [
        (
            "h01_submittask_var_exp3",
            json!({
                "query": "mutation($q: String!, $v: JSON) { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: \"s1\", gapql: $q, variables: $v }] }) { id state error { code message } } } }",
                "variables": { "q": step_explain_q, "v": { "x": exp3 } }
            }),
            "GAP_DEPTH_EXCEEDED",
        ),
        (
            "h01_submittask_var_bomb20",
            json!({
                "query": "mutation($q: String!, $v: JSON) { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: \"s1\", gapql: $q, variables: $v }] }) { id state error { code message } } } }",
                "variables": { "q": step_explain_q, "v": { "x": bomb20 } }
            }),
            "GAP_COMPLEXITY_EXCEEDED",
        ),
        (
            "h01_explain_var_exp3",
            json!({
                "query": "query($q: String!, $v: JSON) { gap { explain(document: $q, variables: $v) { estimatedCost } } }",
                "variables": { "q": step_explain_q, "v": { "x": exp3 } }
            }),
            "GAP_DEPTH_EXCEEDED",
        ),
    ] {
        let (_st, v) = post_json(payload).await;
        let txt = v.to_string();
        assert!(
            txt.contains(expected_code) && !txt.contains("\"COMPLETED\""),
            "{label}: expected {expected_code} (not COMPLETED), got: {txt}"
        );
    }

    // [H-01]: `{"gap": {"explain": null}}` + non-empty errors fails task (NOT COMPLETED).
    let (_st_null_err, v_null_err) = post_json(json!({
        "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s1", gapql: "query { gap { explain(document: \"{ nonExistentField }\") { estimatedCost } } }" }] }) { id state error { code message } steps { id state error { code message } } } } }"#
    }))
    .await;
    assert_eq!(
        v_null_err["data"]["gap"]["submitTask"]["state"], "FAILED",
        "H-01 null explain error must mark task FAILED: {v_null_err}"
    );

    // [H-02]: AST `$var` expansion amplification (100x50KB, 100x100KB) and >100 declared vars.
    let mut fields_100 = String::new();
    for i in 0..100 {
        fields_100.push_str(&format!("k{i}: $big, "));
    }
    let q_amp = format!(
        "query($big: String!) {{ gap {{ explain(document: \"{{ __typename }}\", variables: {{ {fields_100} }}) {{ estimatedCost }} }} }}"
    );
    for (label, size) in [
        ("h02_100x50k", 50_000_usize),
        ("h02_100x100k", 100_000_usize),
    ] {
        let t0 = Instant::now();
        let (_st, v) = post_json(json!({
            "query": q_amp,
            "variables": { "big": "a".repeat(size) }
        }))
        .await;
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "{label} took {:?}",
            t0.elapsed()
        );
        assert_eq!(
            v["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
            "{label}: {v}"
        );
    }
    let decl_500 = (0..500)
        .map(|i| format!("$v{i}: String"))
        .collect::<Vec<_>>()
        .join(", ");
    let t_500 = Instant::now();
    let (_st_500, v_500) = post_json(json!({
        "query": format!("query({decl_500}) {{ __typename }}")
    }))
    .await;
    assert!(t_500.elapsed() < Duration::from_millis(500));
    assert_eq!(
        v_500["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "H-02 500 declared vars: {v_500}"
    );

    // [H-03]: `VariableDefinition.default_value` forwarded through `explain` / `submitTask`.
    let escaped_bomb = serde_json::to_string(&bomb20).unwrap();
    let (_st_def1, v_def1) = post_json(json!({
        "query": format!(
            "query($x: String = {escaped_bomb}) {{ gap {{ explain(document: $x) {{ estimatedCost }} }} }}"
        )
    }))
    .await;
    assert_eq!(
        v_def1["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "H-03 default $x bomb: {v_def1}"
    );
    let (_st_def2, v_def2) = post_json(json!({
        "query": format!(
            "query($v: JSON = {{ x: {escaped_bomb} }}) {{ gap {{ explain(document: {}, variables: $v) {{ estimatedCost }} }} }}",
            serde_json::to_string(step_explain_q).unwrap()
        )
    }))
    .await;
    assert_eq!(
        v_def2["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "H-03 default $v object bomb: {v_def2}"
    );

    // [M-01]: Real FOREACH_ITEM (items[0] ok, items[1] bomb20 -> FAILED; plain text toVar: "gapql" -> COMPLETED).
    let poll_task = |tid: String| async move {
        for _ in 0..80 {
            let (_, v) = post_json(json!({
                "query": format!(
                    r#"query {{ gap {{ task(id: "{tid}") {{ state error {{ code message }} steps {{ id state error {{ code message }} }} }} }} }}"#
                )
            }))
            .await;
            let st_str = v["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
            if matches!(st_str, "COMPLETED" | "FAILED" | "CANCELED" | "REJECTED") {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("task {tid} did not reach terminal state");
    };

    let (_st_fe_bad, v_fe_bad_sub) = post_json(json!({
        "query": format!(
            r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                {{ id: "s1", gapql: "query {{ getPairs(bad: true) }}" }},
                {{ id: "s2", dependsOn: ["s1"], gapql: {}, bindings: [{{ fromStep: "s1", path: "/getPairs", toVar: "gapql", mode: FOREACH_ITEM }}] }}
            ] }}) {{ id state error {{ code message }} steps {{ id state error {{ code message }} }} }} }} }}"#,
            serde_json::to_string(step_gapql_explain_q).unwrap()
        )
    }))
    .await;
    let fe_bad_tid = v_fe_bad_sub["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let v_fe_bad = if !fe_bad_tid.is_empty()
        && v_fe_bad_sub["data"]["gap"]["submitTask"]["state"] == "SUBMITTED"
    {
        poll_task(fe_bad_tid).await
    } else {
        v_fe_bad_sub
    };
    let fe_bad_state = v_fe_bad["data"]["gap"]["task"]["state"]
        .as_str()
        .or_else(|| v_fe_bad["data"]["gap"]["submitTask"]["state"].as_str())
        .unwrap_or("");
    assert_eq!(
        fe_bad_state, "FAILED",
        "M-01 FOREACH_ITEM items[1] bomb20 must fail: {v_fe_bad}"
    );
    assert!(
        v_fe_bad.to_string().contains("GAP_COMPLEXITY_EXCEEDED"),
        "M-01 FOREACH_ITEM error code: {v_fe_bad}"
    );

    let (_st_fe_ok, v_fe_ok_sub) = post_json(json!({
        "query": format!(
            r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                {{ id: "s1", gapql: "query {{ getPairs(bad: false) }}" }},
                {{ id: "s2", dependsOn: ["s1"], gapql: {}, bindings: [{{ fromStep: "s1", path: "/getPairs", toVar: "gapql", mode: FOREACH_ITEM }}] }}
            ] }}) {{ id state error {{ code message }} steps {{ id state error {{ code message }} }} }} }} }}"#,
            serde_json::to_string(step_gapql_plain_q).unwrap()
        )
    }))
    .await;
    let fe_ok_tid = v_fe_ok_sub["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let v_fe_ok = if !fe_ok_tid.is_empty()
        && v_fe_ok_sub["data"]["gap"]["submitTask"]["state"] == "SUBMITTED"
    {
        poll_task(fe_ok_tid).await
    } else {
        v_fe_ok_sub
    };
    let fe_ok_state = v_fe_ok["data"]["gap"]["task"]["state"]
        .as_str()
        .or_else(|| v_fe_ok["data"]["gap"]["submitTask"]["state"].as_str())
        .unwrap_or("");
    assert_eq!(
        fe_ok_state, "COMPLETED",
        "M-01 FOREACH_ITEM plain text toVar=gapql must succeed: {v_fe_ok}"
    );

    // [M-01]: Policy-OFF `PersistedOperationId` in `submitTask`.
    let (_st_pb, v_pb) = post_json(json!({
        "query": format!(
            r#"mutation {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s1", persistedOperationId: "{pid_bomb}" }}] }}) {{ id state error {{ code message }} }} }} }}"#
        )
    }))
    .await;
    assert!(
        v_pb.to_string().contains("GAP_COMPLEXITY_EXCEEDED"),
        "M-01 policy-off persisted bomb must fail GAP_COMPLEXITY_EXCEEDED: {v_pb}"
    );
    let (_st_pe, v_pe) = post_json(json!({
        "query": format!(
            r#"mutation($v: JSON!) {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s1", persistedOperationId: "{pid_exp}", variables: $v }}] }}) {{ id state error {{ code message }} }} }} }}"#
        ),
        "variables": { "v": { "x": exp3 } }
    }))
    .await;
    assert!(
        v_pe.to_string().contains("GAP_DEPTH_EXCEEDED"),
        "M-01 policy-off persisted explain($x=exp3) must fail GAP_DEPTH_EXCEEDED: {v_pe}"
    );

    // [M-02]: Direct `gap-server` policy-OFF cold & warm cache hit + duplicate GET params.
    let (_st_warm1, _) = post_json(json!({ "query": "{ __typename }" })).await;
    let (st_m02_hit, v_m02_hit) = post_json(json!({
        "query": "{ __typename }",
        "variables": { "gapql": bomb20 }
    }))
    .await;
    assert_eq!(
        st_m02_hit,
        StatusCode::UNPROCESSABLE_ENTITY,
        "M-02: {v_m02_hit}"
    );
    assert_eq!(
        v_m02_hit["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "M-02 warm cache hit gapql bomb: {v_m02_hit}"
    );
    let exp_cache_q = "query($d: String!) { gap { explain(document: $d) { estimatedCost } } }";
    let _ =
        post_json(json!({ "query": exp_cache_q, "variables": { "d": "{ __typename }" } })).await;
    let (st_m02_exp, v_m02_exp) = post_json(json!({
        "query": exp_cache_q,
        "variables": { "d": exp4 }
    }))
    .await;
    assert_eq!(
        st_m02_exp,
        StatusCode::UNPROCESSABLE_ENTITY,
        "M-02 exp: {v_m02_exp}"
    );
    assert_eq!(
        v_m02_exp["errors"][0]["extensions"]["code"], "GAP_DEPTH_EXCEEDED",
        "M-02 warm cache hit explain(exp4): {v_m02_exp}"
    );
    for dup_qs in [
        "query=%7B__typename%7D&query=%7B__typename%7D",
        "query=%7B__typename%7D&variables=%7B%7D&variables=%7B%7D",
    ] {
        let err = gap_transport::operation::parse_get_query_params(Some(dup_qs), 65_536, 32)
            .expect_err("duplicate GET param must be rejected");
        assert!(
            format!("{err:?}").contains("400"),
            "M-02 expected 400 for {dup_qs}, got {err:?}"
        );
    }

    // [M-03]: `POST /ag-ui` hash-only APQ (`query` omitted) with `variables["gapql"] = bomb20`.
    let agui_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ag-ui")
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "text/event-stream")
                .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                .body(Body::from(
                    json!({
                        "threadId": "r11-m03",
                        "runId": "r11-m03",
                        "forwardedProps": {
                            "gapql": {
                                "variables": { "gapql": bomb20 },
                                "extensions": {
                                    "persistedQuery": {
                                        "version": 1,
                                        "sha256Hash": pid_typename
                                    }
                                }
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let agui_txt = String::from_utf8_lossy(
        &axum::body::to_bytes(agui_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .into_owned();
    assert!(
        agui_txt.contains("RUN_ERROR") && agui_txt.contains("ComplexityExceeded"),
        "M-03 hash-only APQ bomb must fail RUN_ERROR ComplexityExceeded: {agui_txt}"
    );

    // [M-04]: Inline AST list `[{ gapql: bomb20 }, $undef]` must NOT collapse to None.
    let (_st_m04, v_m04) = post_json(json!({
        "query": format!(
            "query($undef: String) {{ gap {{ explain(document: \"query($a: [JSON]) {{ __typename }}\", variables: {{ a: [{{ gapql: {escaped_bomb} }}, $undef] }}) {{ estimatedCost }} }} }}"
        )
    }))
    .await;
    assert_eq!(
        v_m04["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "M-04 list with $undef must not collapse: {v_m04}"
    );

    // [M-05]: `pipeline` with `persistedOperationId` pointing to `bomb20`.
    let (_st_m05, v_m05) = post_json(json!({
        "query": format!(
            r#"query {{ gap {{ pipeline(input: {{ steps: [{{ id: "p1", persistedOperationId: "{pid_bomb}" }}] }}) {{ state }} }} }}"#
        )
    }))
    .await;
    assert!(
        v_m05.to_string().contains("GAP_COMPLEXITY_EXCEEDED"),
        "M-05 pipeline persisted bomb must fail GAP_COMPLEXITY_EXCEEDED: {v_m05}"
    );

    // [L-01]: Depth-35 inline AST `variables` must fail closed with GAP_DEPTH_EXCEEDED.
    let mut deep_obj = String::from("1");
    for _ in 0..35 {
        deep_obj = format!("{{ a: {deep_obj} }}");
    }
    let (_st_l01, v_l01) = post_json(json!({
        "query": format!(
            "query {{ gap {{ explain(document: \"{{ __typename }}\", variables: {deep_obj}) {{ estimatedCost }} }} }}"
        )
    }))
    .await;
    assert_eq!(
        v_l01["errors"][0]["extensions"]["code"], "GAP_DEPTH_EXCEEDED",
        "L-01 depth 35 inline AST must fail GAP_DEPTH_EXCEEDED: {v_l01}"
    );

    // [L-04]: Non-GAP field `echoParam(gapql: "safe plain text")` must succeed 200 OK.
    let (st_l04, v_l04) = post_json(json!({
        "query": r#"query { echoParam(gapql: "safe plain text") }"#
    }))
    .await;
    assert_eq!(st_l04, StatusCode::OK, "L-04 echoParam: {v_l04}");
    assert_eq!(
        v_l04["data"]["echoParam"], "safe plain text",
        "L-04 echoParam value: {v_l04}"
    );
}

#[tokio::test]
async fn r12_amplification_shadowing_and_fp_regressions() {
    let dir = TempDir::new().unwrap();
    let toml_path = dir.path().join("gap_r12.toml");
    fs::write(
        &toml_path,
        base_config_toml(&dir.path().join("state/gap.db"), false),
    )
    .unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let conn = echo_tenant_and_mutate_connector(
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let assembled = gap_server::assemble::assemble_with_persisted_store(
        &sf,
        &MockShopFactory { connector: conn },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .expect("assemble policy-off gateway for R12");
    let app = router(Arc::clone(&assembled.app_state));

    let post_json = |payload: Value| {
        let app_c = app.clone();
        async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/graphql")
                        .header(CONTENT_TYPE, "application/json")
                        .header(AUTHORIZATION, format!("Bearer {KEY_DEFAULT}"))
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, val)
        }
    };

    let mut bomb20 = String::from("query { ...F0 }\nfragment F0 on Query { ...F1 ...F1 }\n");
    for i in 1..20 {
        bomb20.push_str(&format!(
            "fragment F{i} on Query {{ ...F{} ...F{} }}\n",
            i + 1,
            i + 1
        ));
    }
    bomb20.push_str("fragment F20 on Query { __typename }\n");
    let escaped_bomb = serde_json::to_string(&bomb20).unwrap();
    let step_explain_q = "query($x: String!) { gap { explain(document: $x) { estimatedCost } } }";
    let step_explain_escaped = serde_json::to_string(step_explain_q).unwrap();

    // [R11-H-02]: Duplicate `document: $q` args on `explain` and duplicate `gapql: $q` keys on `submitTask` step.
    let dup_docs = std::iter::repeat_n("document: $q", 32)
        .collect::<Vec<_>>()
        .join(", ");
    let t_dup_arg = Instant::now();
    let (_st, v_dup_arg) = post_json(json!({
        "query": format!("query($q: String!, $v: JSON) {{ gap {{ explain({dup_docs}, variables: $v) {{ estimatedCost }} }} }}"),
        "variables": { "q": "{ __typename }", "v": { "pad": "a".repeat(20_000) } }
    }))
    .await;
    assert!(t_dup_arg.elapsed() < Duration::from_millis(500));
    assert_eq!(
        v_dup_arg["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "R11-H-02 duplicate document arg: {v_dup_arg}"
    );

    let dup_keys = std::iter::repeat_n("gapql: $q", 32)
        .collect::<Vec<_>>()
        .join(", ");
    let t_dup_key = Instant::now();
    let (_st, v_dup_key) = post_json(json!({
        "query": format!("mutation($q: String!, $v: JSON) {{ gap {{ submitTask(input: {{ steps: [{{ id: \"s1\", {dup_keys}, variables: $v }}] }}) {{ id }} }} }}"),
        "variables": { "q": "{ __typename }", "v": { "pad": "a".repeat(20_000) } }
    }))
    .await;
    assert!(t_dup_key.elapsed() < Duration::from_millis(500));
    assert_eq!(
        v_dup_key["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "R11-H-02 duplicate gapql key: {v_dup_key}"
    );

    // [R11-H-03]: 500-step `steps` list rejected fast; 50 repeated `explain` & repeated `input: $in` deduplicated.
    let steps_500 = (0..500)
        .map(|i| format!(r#"{{ id: "s{i}", gapql: $q }}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let t_500 = Instant::now();
    let (_st, v_500) = post_json(json!({
        "query": format!("query($q: String!) {{ gap {{ pipeline(input: {{ steps: [{steps_500}] }}) {{ state }} }} }}"),
        "variables": { "q": "{ __typename }" }
    }))
    .await;
    assert!(t_500.elapsed() < Duration::from_millis(500));
    assert_eq!(
        v_500["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "R11-H-03 500-step list: {v_500}"
    );

    let explains_50 = (0..50)
        .map(|i| format!("e{i}: explain(document: $q, variables: $v) {{ estimatedCost }}"))
        .collect::<Vec<_>>()
        .join(" ");
    let t_exp50 = Instant::now();
    let _ = post_json(json!({
        "query": format!("query($q: String!, $v: JSON) {{ gap {{ {explains_50} }} }}"),
        "variables": { "q": "{ __typename }", "v": { "pad": "a".repeat(5_000) } }
    }))
    .await;
    assert!(
        t_exp50.elapsed() < Duration::from_millis(500),
        "R11-H-03 50 deduplicated explain calls took {:?}",
        t_exp50.elapsed()
    );

    let inputs_20 = (0..20)
        .map(|i| format!("p{i}: pipeline(input: $in) {{ state }}"))
        .collect::<Vec<_>>()
        .join(" ");
    let t_in20 = Instant::now();
    let _ = post_json(json!({
        "query": format!("query($in: PipelineInput!) {{ gap {{ {inputs_20} }} }}"),
        "variables": { "in": { "steps": [{ "id": "s1", "gapql": "{ __typename }" }], "pad": vec!["x"; 2_000] } }
    }))
    .await;
    assert!(
        t_in20.elapsed() < Duration::from_millis(500),
        "R11-H-03 20 deduplicated input:$in calls took {:?}",
        t_in20.elapsed()
    );

    // [R11-M-01]: Multi-op fragment default shadowing across all 3 variants (JSON object, String-in-object, input:$in).
    for (label, doc) in [
        (
            "m01_json_obj_default",
            format!(
                r#"query Op1($v: JSON = {{ x: "{{ __typename }}" }}) {{ ...F }}
query Op2($v: JSON = {{ x: {escaped_bomb} }}) {{ ...F }}
fragment F on Query {{ gap {{ explain(document: {step_explain_escaped}, variables: $v) {{ estimatedCost }} }} }}"#
            ),
        ),
        (
            "m01_string_in_obj_default",
            format!(
                r#"query Op1($d: String = "{{ __typename }}") {{ ...F }}
query Op2($d: String = {escaped_bomb}) {{ ...F }}
fragment F on Query {{ gap {{ explain(document: {step_explain_escaped}, variables: {{ x: $d }}) {{ estimatedCost }} }} }}"#
            ),
        ),
        (
            "m01_input_var_default",
            format!(
                r#"query Op1($in: PipelineInput = {{ steps: [{{ id: "s1", gapql: "{{ __typename }}" }}] }}) {{ ...F }}
query Op2($in: PipelineInput = {{ steps: [{{ id: "s1", gapql: {escaped_bomb} }}] }}) {{ ...F }}
fragment F on Query {{ gap {{ pipeline(input: $in) {{ state }} }} }}"#
            ),
        ),
    ] {
        let (_st, v) = post_json(json!({ "query": doc, "operationName": "Op2" })).await;
        assert_eq!(
            v["errors"][0]["extensions"]["code"], "GAP_COMPLEXITY_EXCEEDED",
            "R11-M-01 {label}: {v}"
        );
    }

    // [R11-L-01]: Active default + 5,000-int unrelated outer variable must NOT false-positive.
    let big_ints: Vec<i64> = (0..5_000).collect();
    let (st_l01, v_l01) = post_json(json!({
        "query": r#"query($d: String = "{ __typename }") { __typename gap { explain(document: $d) { estimatedCost } } }"#,
        "variables": { "big": big_ints }
    }))
    .await;
    assert_eq!(st_l01, StatusCode::OK, "R11-L-01: {v_l01}");
    assert_eq!(v_l01["data"]["__typename"], "Query", "R11-L-01: {v_l01}");
}
