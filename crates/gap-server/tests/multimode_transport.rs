//! End-to-end integration tests for multi-mode transport orchestration (`0/3..3/3`), identical
//! standard GraphQL semantics across all transports, origin provenance & spoof rejection, UDS
//! `peer_cred()`, offline LAN PQC TOFU + drift quarantine, and `SnapshotCache` bootstrap
//! (`OPS-050`, `OPS-051`, `OPS-054`, `OPS-055`, `OPS-056`, `FED-020`, `FED-023`..`FED-025`,
//! `RUN-090`, `INV-01`, `INV-02`, `INV-04`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt as _};
use gap_core::clock::{Clock, SystemClock};
use gap_core::config::GapConfig;
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::ids::TenantId;
use gap_core::snapshot::{BranchStatus, TrustTier};
use gap_core::transport_mode::{
    HttpServerModeConfig, LocalIpcModeConfig, OfflineLanModeConfig, TransportModesConfig,
};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, DescribeResponse, Limits,
    OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse, RowSetChunk,
    SideEffectHint, query_response,
};
use gap_sec::authz::DEFAULT_CEDAR_SCHEMA;
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::egress::EgressPolicy;
use gap_sec::pairing::{HybridPeerKeypair, SasConfirmation};
use gap_server::net_http_client::{HttpClient, HttpRequest};
use gap_server::net_lan_peer::{LanPeerRequest, LanPqcClient, LanPqcConfig};
use gap_server::{
    EmbeddedGatewayBuilder, LanPqcServerMaterial, ServerFile, TransportControllerError,
    derive_branch_uid,
};
use gap_snapshot::SnapshotCacheMiss;
#[cfg(feature = "http3")]
use gap_transport::Http3TlsConfig;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::sync::{Notify, mpsc};

#[cfg(all(feature = "embed-ipc", unix))]
use gap_server::local_ipc::LocalIpcClient;

const TEST_API_KEY: &str = "gap_multimode_test_key_01";

fn test_config_with_sqlite(sqlite_path: &std::path::Path) -> GapConfig {
    let key_hash = hex_encode(&blake3_hash(TEST_API_KEY.as_bytes()));
    let escaped_sqlite = sqlite_path.display().to_string().replace('\\', "\\\\");
    let toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[storage]
sqlite_path = "{escaped_sqlite}"

[server]
shutdown_grace_ms = 2000

[federation]
node_id = "multimode-node"
max_hops = 4

[[api_keys]]
id = "multimode-client"
key_hash = "{key_hash}"
tenant = "default"
scopes = ["read", "read:all", "write"]
"#
    );
    GapConfig::from_toml_str(&toml).expect("valid multimode test config")
}

fn permissive_cedar_policy() -> &'static str {
    r#"
        permit(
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

fn transport_origin_cedar_schema() -> String {
    DEFAULT_CEDAR_SCHEMA.replace(
        "scopes: Set<String>",
        "scopes: Set<String>,\n    transport_origin?: String,\n    transport_uid?: Long,\n    transport_fingerprint?: String",
    )
}

fn shop_connector(
    call_count: Arc<AtomicUsize>,
    slow_gate: Option<(mpsc::UnboundedSender<()>, Arc<Notify>)>,
) -> MockConnector {
    let sdl = r#"
        type Item { id: ID! label: String! }
        type Query {
            shopItems: [Item!]! @cost(weight: 1)
            shopSlow: String! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "shop".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "ab".repeat(32),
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
                name: "shopItems".to_owned(),
                kind: OpKind::Query as i32,
                description: "List shop items".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
            OperationDescriptor {
                name: "shopSlow".to_owned(),
                kind: OpKind::Query as i32,
                description: "Controlled slow operation".to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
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
        .on_query(move |req, _| {
            let count = call_count.fetch_add(1, Ordering::SeqCst) + 1;
            let op = req.operation.clone();
            let gate = slow_gate.clone();
            if op == "shopSlow"
                && let Some((entered_tx, release_notify)) = gate
            {
                let first = stream::once(async move {
                    let _ = entered_tx.send(());
                    release_notify.notified().await;
                    let mut m = Map::new();
                    m.insert("value".to_owned(), json!(format!("slow-ok-{count}")));
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: 0,
                            rows: vec![json_map_to_prost_struct(&m)],
                            last_for_index: true,
                            error: None,
                        })),
                    })
                });
                let tail = stream::once(async {
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Complete(Complete {
                            upstream_calls: 1,
                            ..Complete::default()
                        })),
                    })
                });
                return Ok(Box::pin(first.chain(tail)));
            }
            let mut m1 = Map::new();
            m1.insert("id".to_owned(), json!("item-1"));
            m1.insert("label".to_owned(), json!("Widget"));
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_map_to_prost_struct(&m1)],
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
}

fn dev_lan_material() -> LanPqcServerMaterial {
    #[cfg(feature = "http3")]
    {
        let (cert_pem, key_pem) = Http3TlsConfig::self_signed_pem_for_dev(&[
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("dev self-signed PEM");
        LanPqcServerMaterial::from_pem(&cert_pem, &key_pem).expect("parse PEM")
    }
    #[cfg(not(feature = "http3"))]
    {
        panic!("test requires feature http3 or explicit PEM material")
    }
}

fn in_process_ctx(tenant_slug: &str, scopes: &[&str]) -> RequestContext {
    let mut principal = Principal::new(
        "in-proc-caller",
        PrincipalKind::Human,
        TenantId::new(tenant_slug).unwrap(),
    );
    principal.scopes = scopes.iter().map(|s| (*s).to_owned()).collect();
    RequestContext::try_new(
        uuid::Uuid::now_v7(),
        TenantId::new(tenant_slug).unwrap(),
        principal,
        Instant::now() + Duration::from_secs(15),
        Budget::new(10_000),
        TraceCtx::generate_root(true),
        0,
        None,
        Arc::new(gap_core::snapshot::Snapshot::empty_for_tenant(
            0,
            TenantId::new(tenant_slug).unwrap(),
        )),
    )
    .unwrap()
}

// spec: OPS-050, OPS-051, RUN-090, INV-01, INV-02
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_050_051_multimode_hot_toggle_identical_graphql_and_graceful_drain() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state").join("context.db");
    fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
    let sock_path = dir.path().join("run").join("hub.sock");
    let mut cfg = test_config_with_sqlite(&sqlite_path);
    cfg.limits.request_deadline_ms = 10_000;

    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let release_notify = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let connector = shop_connector(
        Arc::clone(&calls),
        Some((entered_tx, Arc::clone(&release_notify))),
    );

    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch("shop", TrustTier::T0, connector)
        .unwrap()
        .with_cedar_policy(permissive_cedar_policy())
        .unwrap()
        .build()
        .await
        .expect("build embedded gateway");
    gateway
        .transport_controller()
        .set_lan_tls_material(dev_lan_material());

    // 0/3 initial modes active (`OPS-050`), in-process GraphQL works.
    assert_eq!(gateway.transport_controller().status().active_mode_count, 0);
    let mut ctx0 = in_process_ctx("default", &["read", "read:all"]);
    ctx0.snapshot = gateway.assembled().snapshot_handle.pin();
    let in_proc_resp = gateway
        .execute(ctx0, "{ shopItems { id label } }", json!({}), None)
        .await;
    assert!(in_proc_resp.errors.is_empty(), "{in_proc_resp:?}");
    let expected_data = in_proc_resp.data.clone().expect("in-process data");

    // Pre-bind collision validation: colliding fixed ports across `offline_lan` and `http_server`
    // must fail BEFORE opening any listeners (`OPS-050`).
    let colliding = TransportModesConfig {
        local_ipc: LocalIpcModeConfig::default(),
        offline_lan: OfflineLanModeConfig {
            enabled: true,
            listen: "127.0.0.1:49199".to_owned(),
            ..OfflineLanModeConfig::default()
        },
        http_server: HttpServerModeConfig {
            enabled: true,
            listen_override: Some("127.0.0.1:49199".to_owned()),
        },
    };
    assert!(matches!(
        gateway.set_transport_modes(colliding).await,
        Err(TransportControllerError::Config(_))
    ));
    assert_eq!(gateway.transport_controller().status().active_mode_count, 0);

    // Partial-bind failure rollback: starting `local_ipc` + `offline_lan` against an already-occupied
    // port must fail, roll back/stop the staged `local_ipc` listener, remove its socket file, and
    // leave `status()` + `active_modes()` consistent at 0/3 (`OPS-050`, `RUN-090`).
    let occupied_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_addr = occupied_tcp.local_addr().unwrap();
    let rollback_sock = dir.path().join("run").join("rollback.sock");
    let partial_fail = TransportModesConfig {
        local_ipc: LocalIpcModeConfig {
            enabled: true,
            unix_socket: Some(rollback_sock.display().to_string()),
            ..LocalIpcModeConfig::default()
        },
        offline_lan: OfflineLanModeConfig {
            enabled: true,
            listen: occupied_addr.to_string(),
            ..OfflineLanModeConfig::default()
        },
        http_server: HttpServerModeConfig::default(),
    };
    assert!(
        gateway.set_transport_modes(partial_fail).await.is_err(),
        "occupied offline_lan port must fail"
    );
    assert_eq!(gateway.transport_controller().status().active_mode_count, 0);
    assert!(
        !gateway
            .transport_controller()
            .active_modes()
            .local_ipc
            .enabled
    );
    assert!(
        !rollback_sock.exists(),
        "staged UDS socket must be cleaned up on rollback"
    );
    drop(occupied_tcp);

    // 0/3 -> 1/3 (`local_ipc` unix://).
    #[cfg(all(feature = "embed-ipc", unix))]
    let st_1 = gateway
        .enable_local_ipc(LocalIpcModeConfig {
            enabled: true,
            unix_socket: Some(sock_path.display().to_string()),
            ..LocalIpcModeConfig::default()
        })
        .await
        .expect("enable local_ipc 1/3");
    #[cfg(all(feature = "embed-ipc", unix))]
    {
        assert_eq!(st_1.active_mode_count, 1);
        assert!(st_1.local_ipc.enabled);

        let mut uds = LocalIpcClient::connect_unix(&sock_path)
            .await
            .expect("connect unix");
        let uds_resp = uds
            .execute(&gap_core::traits::GraphqlRequest {
                query: Some("{ shopItems { id label } }".to_owned()),
                operation_name: None,
                variables: Map::new(),
                extensions: Map::new(),
            })
            .await
            .expect("uds exec");
        assert!(uds_resp.errors.is_empty());
        assert_eq!(uds_resp.data, Some(expected_data.clone()));
    }

    // 1/3 -> 2/3 (+ `http_server` on 127.0.0.1:0).
    let st_2 = gateway
        .enable_http_server(HttpServerModeConfig {
            enabled: true,
            listen_override: Some("127.0.0.1:0".to_owned()),
        })
        .await
        .expect("enable http_server 2/3");
    assert_eq!(st_2.active_mode_count, 2);
    let http_url = format!(
        "{}/graphql",
        st_2.http_server.bound_endpoint.as_ref().unwrap()
    );

    // 2/3 -> 3/3 (+ `offline_lan` on 127.0.0.1:0).
    let cli_seed = blake3_hash(b"cli-lan-test-peer-seed");
    let cli_id = Arc::new(HybridPeerKeypair::from_seed(cli_seed).unwrap());
    let cli_pk = cli_id.public_key().unwrap();

    let st_3 = gateway
        .enable_offline_lan(OfflineLanModeConfig {
            enabled: true,
            listen: "127.0.0.1:0".to_owned(),
            ..OfflineLanModeConfig::default()
        })
        .await
        .expect("enable offline_lan 3/3");
    assert_eq!(st_3.active_mode_count, 3);
    let lan_ep = st_3.offline_lan.bound_endpoint.clone().unwrap();
    let lan_graphql_url = format!("{lan_ep}/graphql");

    let (nonce, sas) = gateway
        .transport_controller()
        .start_sas_pairing(&cli_pk)
        .unwrap();
    gateway
        .transport_controller()
        .confirm_sas_pairing(
            "laptop-peer",
            &lan_ep,
            &cli_pk,
            &nonce,
            SasConfirmation::Digits(sas.digits),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SystemClock.now_timestamp(),
        )
        .unwrap();

    // Verify all 3 external modes return 100% identical GraphQL data concurrently (`OPS-051`).
    let http_policy = EgressPolicy::for_branch(&http_url, true, ["127.0.0.1/32"]).unwrap();
    let http_client = HttpClient::new(http_policy);
    let http_req = HttpRequest::post(
        http_url.clone(),
        serde_json::to_vec(&json!({ "query": "{ shopItems { id label } }" })).unwrap(),
    )
    .with_header_str("content-type", "application/json")
    .unwrap()
    .with_bearer_token(TEST_API_KEY)
    .unwrap();
    let http_resp = http_client.send(http_req).await.expect("http graphql");
    assert_eq!(http_resp.status.as_u16(), 200);
    let http_json: Value = serde_json::from_slice(&http_resp.body).unwrap();
    assert_eq!(http_json["data"], expected_data);

    let lan_cli_cfg = LanPqcConfig::new("laptop-peer", Arc::clone(&cli_id)).unwrap();
    let lan_mode_cfg = OfflineLanModeConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_owned(),
        lan_allow_cidrs: vec!["127.0.0.0/8".to_owned()],
        ..OfflineLanModeConfig::default()
    };
    let mut cli_store = gap_sec::pairing::LanTrustStore::new_in_memory();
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
    let lan_client =
        LanPqcClient::from_config_and_store(lan_cli_cfg, &lan_mode_cfg, &cli_store).unwrap();
    let mut lan_req = LanPeerRequest::post(
        gateway.transport_controller().lan_node_id(),
        lan_graphql_url,
        serde_json::to_vec(&json!({ "query": "{ shopItems { id label } }" })).unwrap(),
    );
    lan_req
        .headers
        .push(("content-type".to_owned(), "application/json".to_owned()));
    let (_verified_hub, lan_resp) = lan_client
        .send(&mut cli_store, &lan_req)
        .await
        .expect("lan pqc send");
    assert_eq!(lan_resp.status, 200);
    let lan_json: Value = serde_json::from_slice(&lan_resp.body).unwrap();
    assert_eq!(lan_json["data"], expected_data);

    // Verify zero dropped in-flight request when disabling `http_server` (`3/3 -> 1/3`, `RUN-090`).
    let slow_policy = EgressPolicy::for_branch(&http_url, true, ["127.0.0.1/32"]).unwrap();
    let slow_client = HttpClient::new(slow_policy);
    let slow_req = HttpRequest::post(
        http_url.clone(),
        serde_json::to_vec(&json!({ "query": "{ shopSlow }" })).unwrap(),
    )
    .with_header_str("content-type", "application/json")
    .unwrap()
    .with_bearer_token(TEST_API_KEY)
    .unwrap();
    let slow_task = tokio::spawn(async move { slow_client.send(slow_req).await });
    tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
        .await
        .expect("slow query must start upstream before drain")
        .unwrap();

    // Disable `http_server` & `offline_lan` concurrently while `shopSlow` is in-flight (`local_ipc` remains 1/3).
    let gw_ctrl = Arc::clone(gateway.transport_controller());
    let release_clone = Arc::clone(&release_notify);
    let toggle_task = tokio::spawn(async move {
        let mut next = gw_ctrl.active_modes();
        next.http_server.enabled = false;
        next.offline_lan.enabled = false;
        gw_ctrl.set_transport_modes(next).await
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    release_clone.notify_waiters();

    let slow_res = slow_task
        .await
        .unwrap()
        .expect("in-flight HTTP request must drain cleanly");
    assert_eq!(slow_res.status.as_u16(), 200);
    let slow_val: Value = serde_json::from_slice(&slow_res.body).unwrap();
    assert!(
        slow_val["data"]["shopSlow"]
            .as_str()
            .unwrap()
            .starts_with("slow-ok-")
    );

    let st_1_after = toggle_task.await.unwrap().expect("drain to 1/3");
    assert_eq!(st_1_after.active_mode_count, 1);
    assert!(st_1_after.local_ipc.enabled);

    // 1/3 -> 0/3 shutdown cleanly.
    let st_0 = gateway
        .transport_controller()
        .disable_all()
        .await
        .expect("disable all 0/3");
    assert_eq!(st_0.active_mode_count, 0);
}

// spec: OPS-056, OPS-055, FED-020, INV-04
#[cfg(all(feature = "embed-ipc", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_056_055_cedar_origin_policy_peer_cred_uid_and_spoof_rejection() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state").join("context.db");
    fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
    let sock_dir = dir.path().join("run");
    let sock_path = sock_dir.join("hub.sock");
    let cfg = test_config_with_sqlite(&sqlite_path);

    let schema = transport_origin_cedar_schema();
    // Policy: only `local_unix_socket` from current OS owner UID is permitted `Execute`;
    // `http_server` and `offline_lan_pqc` are denied `Execute` (`OPS-055`, `OPS-056`, `INV-04`).
    // Querying current UID via secure UDS after bind; compile policy after obtaining UID!
    let expected_uid = fs::metadata(dir.path()).unwrap().uid();
    let policy = format!(
        r#"
        permit(
            principal,
            action == Action::"Discover",
            resource
        ) when {{
            principal.tenant == resource.tenant
        }};
        permit(
            principal,
            action == Action::"Execute",
            resource
        ) when {{
            principal.tenant == resource.tenant &&
            principal has transport_origin &&
            principal.transport_origin == "local_unix_socket" &&
            principal has transport_uid &&
            principal.transport_uid == {expected_uid}
        }};
        forbid(
            principal,
            action == Action::"Execute",
            resource
        ) when {{
            principal has transport_origin &&
            (principal.transport_origin == "http_server" || principal.transport_origin == "offline_lan_pqc")
        }};
        "#
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch("shop", TrustTier::T0, shop_connector(calls, None))
        .unwrap()
        .with_cedar_policy_with_schema(&schema, policy)
        .unwrap()
        .build()
        .await
        .unwrap();
    gateway
        .transport_controller()
        .set_lan_tls_material(dev_lan_material());

    let snap = gateway
        .set_transport_modes(TransportModesConfig {
            local_ipc: LocalIpcModeConfig {
                enabled: true,
                unix_socket: Some(sock_path.display().to_string()),
                ..LocalIpcModeConfig::default()
            },
            offline_lan: OfflineLanModeConfig {
                enabled: true,
                listen: "127.0.0.1:0".to_owned(),
                ..OfflineLanModeConfig::default()
            },
            http_server: HttpServerModeConfig {
                enabled: true,
                listen_override: Some("127.0.0.1:0".to_owned()),
            },
        })
        .await
        .expect("start 3/3");

    // Verify 0700 socket dir / 0600 socket file (`FED-020`, `OPS-055`).
    assert_eq!(
        fs::symlink_metadata(&sock_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 1. `local_ipc` succeeds under `transport_origin == "local_unix_socket"` & `transport_uid == expected_uid`.
    let mut uds = LocalIpcClient::connect_unix(&sock_path).await.unwrap();
    let uds_ok = uds
        .execute(&gap_core::traits::GraphqlRequest {
            query: Some("{ shopItems { id } }".to_owned()),
            operation_name: None,
            variables: Map::new(),
            extensions: Map::new(),
        })
        .await
        .unwrap();
    assert!(uds_ok.errors.is_empty(), "UDS must succeed: {uds_ok:?}");
    assert_eq!(uds_ok.data.unwrap()["shopItems"][0]["id"], "item-1");

    // 2. Spoofed origin attributes on UDS must be rejected fail-closed (`OPS-056`).
    let uds_spoof = uds
        .execute_raw_json(r#"{"query":"{ shopItems { id } }","transport_origin":"http_server"}"#)
        .await
        .unwrap();
    assert!(
        !uds_spoof.errors.is_empty(),
        "spoofed UDS payload must fail closed"
    );

    // 3. `http_server` request is stamped `TransportOrigin::HttpServer` and forbidden by Cedar (`OPS-056`).
    let http_url = format!(
        "{}/graphql",
        snap.http_server.bound_endpoint.as_ref().unwrap()
    );
    let client =
        HttpClient::new(EgressPolicy::for_branch(&http_url, true, ["127.0.0.1/32"]).unwrap());
    let http_denied = client
        .send(
            HttpRequest::post(
                http_url.clone(),
                serde_json::to_vec(&json!({ "query": "{ shopItems { id } }" })).unwrap(),
            )
            .with_header_str("content-type", "application/json")
            .unwrap()
            .with_bearer_token(TEST_API_KEY)
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        http_denied.status.as_u16(),
        403,
        "HTTP must be denied by Cedar transport_origin rule"
    );

    // 4. Caller-supplied spoofed HTTP origin headers or body attributes must fail 403 (`OPS-056`).
    let hdr_spoof = client
        .send(
            HttpRequest::post(
                http_url.clone(),
                serde_json::to_vec(&json!({ "query": "{ shopItems { id } }" })).unwrap(),
            )
            .with_header_str("content-type", "application/json")
            .unwrap()
            .with_header_str("x-transport-origin", "local_unix_socket")
            .unwrap()
            .with_bearer_token(TEST_API_KEY)
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hdr_spoof.status.as_u16(), 403);

    let body_spoof = client
        .send(
            HttpRequest::post(
                http_url,
                br#"{"query":"{ shopItems { id } }","extensions":{"gap":{"transport_origin":"local_unix_socket"}}}"#.to_vec(),
            )
            .with_header_str("content-type", "application/json")
            .unwrap()
            .with_bearer_token(TEST_API_KEY)
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_spoof.status.as_u16(), 403);

    gateway.transport_controller().shutdown().await;
}

// spec: FED-023, FED-024, FED-025
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fed_023_025_lan_sas_tofu_t2_default_and_key_drift_quarantine() {
    Box::pin(fed_023_025_setup_and_run()).await;
}

async fn lan_send_boxed(
    client: &LanPqcClient,
    store: &mut gap_sec::pairing::LanTrustStore,
    req: &LanPeerRequest,
) -> Result<
    (
        gap_net::lan_peer::VerifiedLanPeer,
        gap_server::net_lan_peer::LanPeerResponse,
    ),
    gap_net::lan_peer::LanPqcError,
> {
    Box::pin(client.send(store, req)).await
}

async fn fed_023_025_setup_and_run() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state").join("context.db");
    fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
    let cfg = test_config_with_sqlite(&sqlite_path);

    let calls = Arc::new(AtomicUsize::new(0));
    let gateway = Box::pin(
        EmbeddedGatewayBuilder::from_config(cfg)
            .with_branch("shop", TrustTier::T0, shop_connector(calls, None))
            .unwrap()
            .with_cedar_policy(permissive_cedar_policy())
            .unwrap()
            .build(),
    )
    .await
    .unwrap();
    gateway
        .transport_controller()
        .set_lan_tls_material(dev_lan_material());

    let snap = Box::pin(gateway.enable_offline_lan(OfflineLanModeConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_owned(),
        ..OfflineLanModeConfig::default()
    }))
    .await
    .expect("start offline_lan");
    let lan_ep = snap.offline_lan.bound_endpoint.clone().unwrap();
    let lan_url = format!("{lan_ep}/graphql");

    let peer_seed_1 = blake3_hash(b"peer-alpha-original");
    let peer_id_1 = Arc::new(HybridPeerKeypair::from_seed(peer_seed_1).unwrap());
    let peer_pk_1 = peer_id_1.public_key().unwrap();

    // TOFU pairing via SAS defaults peer to `TrustTier::T2` (`FED-025`).
    let (nonce, sas) = gateway
        .transport_controller()
        .start_sas_pairing(&peer_pk_1)
        .unwrap();
    let rec = gateway
        .transport_controller()
        .confirm_sas_pairing(
            "peer-alpha",
            &lan_ep,
            &peer_pk_1,
            &nonce,
            SasConfirmation::Digits(sas.digits),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SystemClock.now_timestamp(),
        )
        .unwrap();
    assert_eq!(rec.trust_tier, TrustTier::T2);
    assert_eq!(rec.status, BranchStatus::Active);

    // Setup client trust store pinning hub identity.
    let mut cli_store = gap_sec::pairing::LanTrustStore::new_in_memory();
    let hub_pk = gateway
        .transport_controller()
        .lan_identity()
        .public_key()
        .unwrap();
    let h_nonce = gap_sec::pairing::generate_pairing_nonce().unwrap();
    let h_sas = gap_sec::pairing::derive_sas(&peer_pk_1, &hub_pk, &h_nonce).unwrap();
    cli_store
        .pair_with_sas(
            gap_sec::pairing::SasPairingRequest {
                peer_id: gateway.transport_controller().lan_node_id(),
                endpoint: &lan_ep,
                pinned_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                local_pk: &peer_pk_1,
                remote_pk: &hub_pk,
                nonce: &h_nonce,
                confirmation: SasConfirmation::Digits(h_sas.digits),
            },
            SystemClock.now_timestamp(),
        )
        .unwrap();
    let lan_mode = OfflineLanModeConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_owned(),
        lan_allow_cidrs: vec!["127.0.0.0/8".to_owned()],
        ..OfflineLanModeConfig::default()
    };

    // Valid keypair succeeds over PQC TLS 1.3 + RFC 10073.
    let ok_client = LanPqcClient::from_config_and_store(
        LanPqcConfig::new("peer-alpha", Arc::clone(&peer_id_1)).unwrap(),
        &lan_mode,
        &cli_store,
    )
    .unwrap();
    let mut ok_req = LanPeerRequest::post(
        gateway.transport_controller().lan_node_id(),
        lan_url.clone(),
        serde_json::to_vec(&json!({ "query": "{ shopItems { id } }" })).unwrap(),
    );
    ok_req
        .headers
        .push(("content-type".to_owned(), "application/json".to_owned()));
    let (_p, resp) = lan_send_boxed(&ok_client, &mut cli_store, &ok_req)
        .await
        .expect("paired LAN peer succeeds");
    assert_eq!(resp.status, 200);

    // Present a divergent keypair claiming `"peer-alpha"`: unauthenticated inbound handshake MUST be
    // rejected WITHOUT quarantining the legitimate `"peer-alpha"` record (C-3 DoS resistance).
    let drifted_id =
        Arc::new(HybridPeerKeypair::from_seed(blake3_hash(b"peer-alpha-evil")).unwrap());
    let drifted_pk = drifted_id.public_key().unwrap();
    let drifted_client = LanPqcClient::from_config_and_store(
        LanPqcConfig::new("peer-alpha", drifted_id).unwrap(),
        &lan_mode,
        &cli_store,
    )
    .unwrap();
    let drift_err = lan_send_boxed(&drifted_client, &mut cli_store, &ok_req).await;
    assert!(drift_err.is_err(), "spoofed inbound key must be rejected");

    // Legitimate `"peer-alpha"` stays `BranchStatus::Active` and continues to succeed.
    let after_spoof = gateway.transport_controller().trust_store().snapshot();
    assert_eq!(
        after_spoof
            .get("peer-alpha")
            .expect("peer still present")
            .status,
        BranchStatus::Active
    );
    let (_p2, resp2) = lan_send_boxed(&ok_client, &mut cli_store, &ok_req)
        .await
        .expect("legitimate peer must remain active after inbound spoof attempt");
    assert_eq!(resp2.status, 200);

    // Outbound verification (`verify_peer_public_key`) DOES quarantine a drifted key as `BranchStatus::Drift`
    // (`FED-024`, `FED-025`), blocking even the original key until operator re-verification.
    let mut outbound_store = gateway.transport_controller().trust_store().snapshot();
    assert!(
        outbound_store
            .verify_peer_public_key("peer-alpha", &drifted_pk, SystemClock.now_timestamp())
            .is_err(),
        "outbound drifted key must be rejected"
    );
    assert_eq!(
        outbound_store
            .get("peer-alpha")
            .expect("peer still present")
            .status,
        BranchStatus::Drift
    );
    assert!(
        outbound_store
            .verify_peer_public_key("peer-alpha", &peer_pk_1, SystemClock.now_timestamp())
            .is_err(),
        "quarantined peer must block subsequent verification until cleared"
    );

    Box::pin(gateway.transport_controller().shutdown()).await;
}

// spec: OPS-054
#[tokio::test]
async fn ops_054_snapshot_cache_warm_load_and_tamper_fallback_across_profiles() {
    for profile in ["dev", "prod"] {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let toml_path = dir.path().join("gap.toml");
        let escaped_sqlite = state_dir
            .join("context.db")
            .display()
            .to_string()
            .replace('\\', "\\\\");
        let key_hash = hex_encode(&blake3_hash(TEST_API_KEY.as_bytes()));
        fs::write(
            &toml_path,
            format!(
                r#"
profile = "{profile}"

[storage]
sqlite_path = "{escaped_sqlite}"

[[api_keys]]
id = "k1"
key_hash = "{key_hash}"
tenant = "default"
scopes = ["read", "read:all"]
"#
            ),
        )
        .unwrap();

        // 1. Cold start misses (`NotFound`) and writes verified entry under `state/snapshot_cache`.
        let gw1 = EmbeddedGatewayBuilder::from_server_file(ServerFile::load(&toml_path).unwrap())
            .build()
            .await
            .expect("cold assemble");
        let st1 = gw1.snapshot_cache_status().clone();
        assert!(!st1.from_cache, "profile={profile} cold start must miss");
        assert_eq!(st1.miss_reason, Some(SnapshotCacheMiss::NotFound));
        assert!(st1.entry_path.exists());
        let expected_hash = gw1.assembled().snapshot_handle.pin().branch_set_hash;
        let _ = derive_branch_uid(&gap_core::ids::BranchId::new("shop").unwrap());

        // 2. Second cold start hits verified cache (`from_cache == true`).
        let gw2 = EmbeddedGatewayBuilder::from_server_file(ServerFile::load(&toml_path).unwrap())
            .build()
            .await
            .expect("warm assemble");
        let st2 = gw2.snapshot_cache_status().clone();
        assert!(
            st2.from_cache,
            "profile={profile} warm start must hit cache: {st2:?}"
        );
        assert_eq!(st2.miss_reason, None);
        assert_eq!(st2.cache_key, st1.cache_key);
        assert_eq!(
            gw2.assembled().snapshot_handle.pin().branch_set_hash,
            expected_hash
        );

        // 3. Corrupting cached file triggers fail-closed miss + live fallback + healing.
        fs::write(&st2.entry_path, b"corrupt-tampered-bytes").unwrap();
        let gw3 = EmbeddedGatewayBuilder::from_server_file(ServerFile::load(&toml_path).unwrap())
            .build()
            .await
            .expect("tamper fallback assemble");
        let st3 = gw3.snapshot_cache_status().clone();
        assert!(
            !st3.from_cache,
            "profile={profile} tampered cache must fail closed"
        );
        assert!(st3.miss_reason.is_some());
        assert_eq!(
            gw3.assembled().snapshot_handle.pin().branch_set_hash,
            expected_hash
        );

        // 4. Healed cache hits cleanly on subsequent start.
        let gw4 = EmbeddedGatewayBuilder::from_server_file(ServerFile::load(&toml_path).unwrap())
            .build()
            .await
            .expect("healed warm assemble");
        assert!(gw4.snapshot_cache_status().from_cache);
    }
}
