//! End-to-end M17 integration tests covering Thread-per-Core `SO_REUSEPORT` runtime drain,
//! `lan+pqc://` auto-negotiated `GAPB` binary pipelining + `GapWireBatchRequest` + HTTP/1.1
//! coexistence + security gates, and `unix://` `GAPB` pre-parse `ResponseCache` fast-path
//! isolation (`OPS-058`, `OPS-059`, `OPS-060`, `FED-028`, `FED-029`, `RUN-106`..`RUN-108`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{self, StreamExt as _};
use gap_core::clock::{Clock, SystemClock};
use gap_core::config::GapConfig;
use gap_core::snapshot::TrustTier;
use gap_core::transport_mode::{HttpServerModeConfig, LocalIpcModeConfig, OfflineLanModeConfig};
use gap_net::lan_peer::{
    LanPeerRequest, LanPqcClient, LanPqcConfig, LanPqcConnector, read_lan_wire_frame,
    write_lan_wire_frame,
};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, DescribeResponse, Limits,
    MutateResponse, MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol,
    QueryResponse, RowSetChunk, SideEffectHint, query_response,
};
use gap_proto::wire::{
    DEFAULT_MAX_FRAME_BYTES, GapWireFrame, GapWireHeader, GapWireRequest, gap_wire_frame,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::egress::EgressPolicy;
use gap_sec::pairing::{HybridPeerKeypair, LanTrustStore, SasConfirmation, SasPairingRequest};
use gap_server::net_http_client::{HttpClient, HttpRequest};
use gap_server::{EmbeddedGatewayBuilder, LanPqcServerMaterial};
#[cfg(feature = "http3")]
use gap_transport::Http3TlsConfig;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::sync::{Notify, mpsc};

#[cfg(all(feature = "embed-ipc", unix))]
use gap_server::local_ipc::LocalIpcClient;

const API_KEY_DEFAULT: &str = "gap_m17_default_key_01";
const API_KEY_OTHER: &str = "gap_m17_other_tenant_key_02";

fn m17_config(sqlite_path: &std::path::Path, extra_toml: &str) -> GapConfig {
    let h_default = hex_encode(&blake3_hash(API_KEY_DEFAULT.as_bytes()));
    let h_other = hex_encode(&blake3_hash(API_KEY_OTHER.as_bytes()));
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
node_id = "m17-node"
max_hops = 4

[limits]
max_root_fields = 4

[[api_keys]]
id = "m17-default-client"
key_hash = "{h_default}"
tenant = "default"
scopes = ["read", "read:all", "write"]

[[api_keys]]
id = "m17-other-client"
key_hash = "{h_other}"
tenant = "other"
scopes = ["read", "read:all"]

{extra_toml}
"#
    );
    GapConfig::from_toml_str(&toml).expect("valid m17 test config")
}

fn permissive_tenant_policy() -> &'static str {
    r#"
        permit(
            principal,
            action in [
                Action::"Discover",
                Action::"Execute",
                Action::"Traverse",
                Action::"SubmitTask",
                Action::"CancelTask",
                Action::"AdminSchema"
            ],
            resource
        ) when {
            principal.tenant == resource.tenant
        };
        permit(
            principal,
            action == Action::"Mutate",
            resource
        ) when {
            principal.tenant == resource.tenant &&
            principal.scopes.contains("write")
        };
    "#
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
        type Mutation {
            shopUpdate(label: String!): String! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "shop".to_owned(),
        connector_version: "1.4.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "cd".repeat(32),
        capabilities: Some(ProtoCapabilities {
            foreach_batch: true,
            idempotency: true,
            dry_run: true,
            ..ProtoCapabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 64,
            max_in_flight: 16,
            max_page_size: 1000,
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
            OperationDescriptor {
                name: "shopUpdate".to_owned(),
                kind: OpKind::Mutation as i32,
                description: "Update shop label".to_owned(),
                side_effect_hint: SideEffectHint::SeReversible as i32,
                idempotent_hint: false,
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
            let n = call_count.fetch_add(1, Ordering::SeqCst) + 1;
            let op_name = req.operation;
            let gate = slow_gate.clone();
            if op_name == "shopSlow"
                && let Some((entered_tx, release)) = gate
            {
                let first = stream::once(async move {
                    let _ = entered_tx.send(());
                    release.notified().await;
                    let mut m = Map::new();
                    m.insert("value".to_owned(), json!(format!("slow-ok-{n}")));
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
        .on_mutate(|req, _| {
            let mut m = Map::new();
            m.insert(
                "value".to_owned(),
                json!(format!("updated:{}", req.operation)),
            );
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                was_replayed: false,
                result: Some(json_map_to_prost_struct(&m)),
                dry_run_report: None,
                compensation_token: String::new(),
                error: None,
            })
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
        panic!("test requires feature http3")
    }
}

// spec: OPS-059, OPS-060, RUN-090
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_059_060_thread_per_core_http_server_concurrent_load_and_drain() {
    Box::pin(ops_059_060_inner()).await;
}

async fn ops_059_060_inner() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state").join("context.db");
    fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
    let cfg = m17_config(
        &sqlite_path,
        r#"
[server.runtime]
topology = "thread_per_core"
shards = 2
wait_strategy = "adaptive"
tcp_nodelay = true
listen_backlog = 1024
"#,
    );

    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let release_notify = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let connector = shop_connector(
        Arc::clone(&calls),
        Some((entered_tx, Arc::clone(&release_notify))),
    );

    let gateway = Box::pin(
        EmbeddedGatewayBuilder::from_config(cfg)
            .with_branch("shop", TrustTier::T0, connector)
            .unwrap()
            .with_cedar_policy(permissive_tenant_policy())
            .unwrap()
            .build(),
    )
    .await
    .expect("build thread_per_core gateway");

    let status = gateway
        .enable_http_server(HttpServerModeConfig {
            enabled: true,
            listen_override: Some("127.0.0.1:0".to_owned()),
        })
        .await
        .expect("enable thread_per_core http_server");
    assert_eq!(status.active_mode_count, 1);
    let http_url = format!("{}/graphql", status.http_server.bound_endpoint.unwrap());

    let expected_data = json!({ "shopItems": [{ "id": "item-1", "label": "Widget" }] });
    let policy = EgressPolicy::for_branch(&http_url, true, ["127.0.0.1/32"]).unwrap();
    let client = Arc::new(HttpClient::new(policy));

    stream::iter(0..24_usize)
        .for_each_concurrent(8, |_| {
            let cli = Arc::clone(&client);
            let url = http_url.clone();
            let expected = expected_data.clone();
            async move {
                let req = HttpRequest::post(
                    url,
                    serde_json::to_vec(&json!({ "query": "{ shopItems { id label } }" })).unwrap(),
                )
                .with_header_str("content-type", "application/json")
                .unwrap()
                .with_bearer_token(API_KEY_DEFAULT)
                .unwrap();
                let resp = cli.send(req).await.expect("http req");
                assert_eq!(resp.status.as_u16(), 200);
                let body: Value = serde_json::from_slice(&resp.body).unwrap();
                assert_eq!(body["data"], expected);
            }
        })
        .await;

    // Verify graceful drain preserves active requests on Thread-per-Core SO_REUSEPORT shards.
    let slow_req = HttpRequest::post(
        http_url,
        serde_json::to_vec(&json!({ "query": "{ shopSlow }" })).unwrap(),
    )
    .with_header_str("content-type", "application/json")
    .unwrap()
    .with_bearer_token(API_KEY_DEFAULT)
    .unwrap();
    let slow_client = Arc::clone(&client);
    let slow_task = tokio::spawn(async move { slow_client.send(slow_req).await });
    tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
        .await
        .expect("slow request entered")
        .unwrap();

    let ctrl = Arc::clone(gateway.transport_controller());
    let disable_task = tokio::spawn(async move { ctrl.disable_all().await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    release_notify.notify_waiters();

    let slow_resp = slow_task.await.unwrap().expect("in-flight slow ok");
    assert_eq!(slow_resp.status.as_u16(), 200);
    let slow_json: Value = serde_json::from_slice(&slow_resp.body).unwrap();
    assert!(
        slow_json["data"]["shopSlow"]
            .as_str()
            .unwrap()
            .starts_with("slow-ok-")
    );

    let drained = disable_task.await.unwrap().expect("clean shutdown");
    assert_eq!(drained.active_mode_count, 0);
}

// spec: FED-028, FED-029, SEC-011, OPS-056, INV-20
#[test]
fn fed_028_029_offline_lan_gapb_pipelined_batch_security_and_http1_coexistence() {
    // Unoptimized debug frames for dual PQC TLS 1.3 ML-DSA-65 + X25519MLKEM768 handshakes
    // exceed macOS default 2MB thread stacks; allocate 8MB for test driver and Tokio workers.
    std::thread::Builder::new()
        .name("fed_028_029".to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(fed_028_029_inner()));
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn fed_028_029_inner() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state").join("context.db");
    fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
    let cfg = m17_config(&sqlite_path, "");
    let calls = Arc::new(AtomicUsize::new(0));

    let gateway = Box::pin(
        EmbeddedGatewayBuilder::from_config(cfg)
            .with_branch("shop", TrustTier::T0, shop_connector(calls, None))
            .unwrap()
            .with_cedar_policy(permissive_tenant_policy())
            .unwrap()
            .build(),
    )
    .await
    .expect("build gateway");
    gateway
        .transport_controller()
        .set_lan_tls_material(dev_lan_material());

    let st = Box::pin(gateway.enable_offline_lan(OfflineLanModeConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_owned(),
        ..OfflineLanModeConfig::default()
    }))
    .await
    .expect("enable offline_lan");
    let lan_ep = st.offline_lan.bound_endpoint.clone().unwrap();
    let lan_graphql_url = format!("{lan_ep}/graphql");
    let server_node_id = gateway.transport_controller().lan_node_id();
    let hub_pk = gateway
        .transport_controller()
        .lan_identity()
        .public_key()
        .unwrap();

    let cli_id = Arc::new(HybridPeerKeypair::from_seed(blake3_hash(b"m17-cli-lan-seed")).unwrap());
    let cli_pk = cli_id.public_key().unwrap();
    let (nonce, sas) = gateway
        .transport_controller()
        .start_sas_pairing(&cli_pk)
        .unwrap();
    gateway
        .transport_controller()
        .confirm_sas_pairing(
            "m17-cli-peer",
            &lan_ep,
            &cli_pk,
            &nonce,
            SasConfirmation::Digits(sas.digits),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SystemClock.now_timestamp(),
        )
        .unwrap();

    let mut cli_store = LanTrustStore::new_in_memory();
    let hub_nonce = gap_sec::pairing::generate_pairing_nonce().unwrap();
    let hub_sas = gap_sec::pairing::derive_sas(&cli_pk, &hub_pk, &hub_nonce).unwrap();
    cli_store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: server_node_id,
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

    let lan_cli_cfg = LanPqcConfig::new("m17-cli-peer", Arc::clone(&cli_id)).unwrap();
    let lan_mode_cfg = OfflineLanModeConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_owned(),
        lan_allow_cidrs: vec!["127.0.0.0/8".to_owned()],
        ..OfflineLanModeConfig::default()
    };
    let lan_client =
        LanPqcClient::from_config_and_store(lan_cli_cfg.clone(), &lan_mode_cfg, &cli_store)
            .unwrap();
    let expected_data = json!({ "shopItems": [{ "id": "item-1", "label": "Widget" }] });

    // 1. GAPB v1 pipelined execution over authenticated PQC LAN tunnel (`FED-028`).
    let pipelined_reqs: Vec<GapWireRequest> = (10..14_u64)
        .map(|sid| GapWireRequest {
            stream_id: sid,
            query: "{ shopItems { id label } }".to_owned(),
            operation_name: String::new(),
            variables_json: Bytes::new(),
            extensions_json: Bytes::new(),
            idempotency_key: String::new(),
            headers: Vec::new(),
            media_type: "application/graphql-response+json".to_owned(),
        })
        .collect();
    let (_peer, pipelined_resps) = Box::pin(lan_client.send_binary_pipelined(
        &mut cli_store,
        server_node_id,
        &lan_ep,
        pipelined_reqs,
        DEFAULT_MAX_FRAME_BYTES,
    ))
    .await
    .expect("GAPB pipelined LAN execution");
    assert_eq!(pipelined_resps.len(), 4);
    for (idx, r) in pipelined_resps.iter().enumerate() {
        assert_eq!(r.stream_id, 10 + u64::try_from(idx).unwrap());
        assert_eq!(r.status_code, 200);
        let v: Value = serde_json::from_slice(&r.body_json).unwrap();
        assert_eq!(v["data"], expected_data);
    }

    // 2. Bounded GapWireBatchRequest (`FED-029`) + Zero Token Passthrough (`SEC-011`).
    // Notice item 2 carries `Authorization: Bearer API_KEY_DEFAULT` (`write` scope) trying a
    // mutation: Zero Token Passthrough strips it so the LAN peer stays without `write` scope and
    // is denied by Cedar (`403` or GraphQL FORBIDDEN), while item 0/1 reads succeed (`FED-029`).
    let batch_reqs = vec![
        GapWireRequest {
            stream_id: 1,
            query: "{ shopItems { id label } }".to_owned(),
            operation_name: String::new(),
            variables_json: Bytes::new(),
            extensions_json: Bytes::new(),
            idempotency_key: String::new(),
            headers: Vec::new(),
            media_type: "application/graphql-response+json".to_owned(),
        },
        GapWireRequest {
            stream_id: 2,
            query: "mutation { shopUpdate(label: \"escalate\") }".to_owned(),
            operation_name: String::new(),
            variables_json: Bytes::new(),
            extensions_json: Bytes::new(),
            idempotency_key: "lan-mut-1".to_owned(),
            headers: vec![GapWireHeader {
                key: "authorization".to_owned(),
                value: format!("Bearer {API_KEY_DEFAULT}"),
            }],
            media_type: "application/graphql-response+json".to_owned(),
        },
        GapWireRequest {
            stream_id: 3,
            query: "{ shopItems { id label } }".to_owned(),
            operation_name: String::new(),
            variables_json: Bytes::new(),
            extensions_json: Bytes::new(),
            idempotency_key: String::new(),
            headers: Vec::new(),
            media_type: "application/graphql-response+json".to_owned(),
        },
    ];
    let (_peer, batch_resp) = Box::pin(lan_client.send_binary_batch(
        &mut cli_store,
        server_node_id,
        &lan_ep,
        77,
        batch_reqs,
        DEFAULT_MAX_FRAME_BYTES,
    ))
    .await
    .expect("GAPB batch LAN execution");
    assert_eq!(batch_resp.batch_id, 77);
    assert_eq!(batch_resp.responses.len(), 3);
    assert_eq!(batch_resp.responses[0].status_code, 200);
    assert_eq!(batch_resp.responses[2].status_code, 200);
    let mut_body: Value = serde_json::from_slice(&batch_resp.responses[1].body_json).unwrap();
    assert!(
        !mut_body["errors"].as_array().unwrap().is_empty(),
        "bearer credential must NOT escalate LAN peer scopes (SEC-011): {mut_body}"
    );

    // Oversized batch (`5 > max_root_fields=4`) must fail closed (`FED-029`).
    let oversized_reqs: Vec<GapWireRequest> = (1..=5_u64)
        .map(|sid| GapWireRequest {
            stream_id: sid,
            query: "{ shopItems { id } }".to_owned(),
            operation_name: String::new(),
            variables_json: Bytes::new(),
            extensions_json: Bytes::new(),
            idempotency_key: String::new(),
            headers: Vec::new(),
            media_type: String::new(),
        })
        .collect();
    let err_over = Box::pin(lan_client.send_binary_batch(
        &mut cli_store,
        server_node_id,
        &lan_ep,
        88,
        oversized_reqs,
        DEFAULT_MAX_FRAME_BYTES,
    ))
    .await
    .expect_err("oversized GAPB batch must fail closed");
    assert!(
        err_over.to_string().contains("COMPLEXITY_EXCEEDED")
            || err_over.to_string().contains("422"),
        "unexpected batch cap error: {err_over}"
    );

    // 3. Adversarial server-side enforcement using raw unsanitized GAPB frames (`OPS-056`, `INV-20`).
    let raw_connector =
        LanPqcConnector::from_config_and_store(lan_cli_cfg, &lan_mode_cfg, &cli_store).unwrap();
    let raw_conn = Box::pin(raw_connector.connect(&mut cli_store, server_node_id, &lan_ep))
        .await
        .expect("raw PQC TLS connect");
    let (mut tls_stream, _) = raw_conn.into_inner();

    for (sid, hdr_key, hdr_val) in [
        (201_u64, "x-transport-origin", "local_unix_socket"),
        (202_u64, "x-gap-hop-count", "9"),
        (203_u64, "x-gap-trace-path", server_node_id),
    ] {
        let frame = GapWireFrame {
            payload: Some(gap_wire_frame::Payload::Request(GapWireRequest {
                stream_id: sid,
                query: "{ shopItems { id label } }".to_owned(),
                operation_name: String::new(),
                variables_json: Bytes::new(),
                extensions_json: Bytes::new(),
                idempotency_key: String::new(),
                headers: vec![GapWireHeader {
                    key: hdr_key.to_owned(),
                    value: hdr_val.to_owned(),
                }],
                media_type: "application/graphql-response+json".to_owned(),
            })),
        };
        write_lan_wire_frame(&mut tls_stream, &frame, DEFAULT_MAX_FRAME_BYTES)
            .await
            .expect("write adversarial frame");
        let reply = read_lan_wire_frame(&mut tls_stream, DEFAULT_MAX_FRAME_BYTES)
            .await
            .expect("read adversarial reply");
        match reply.payload {
            Some(gap_wire_frame::Payload::Response(r)) => {
                assert_eq!(r.stream_id, sid);
                assert_eq!(
                    r.status_code,
                    403,
                    "expected 403 for `{hdr_key}={hdr_val}`, got status {} body {}",
                    r.status_code,
                    String::from_utf8_lossy(&r.body_json)
                );
            }
            other => panic!("expected GapWireResponse(403) for `{hdr_key}`, got {other:?}"),
        }
    }

    // 4. Legacy HTTP/1.1 coexistence on the exact same `lan+pqc://` acceptor (`FED-028`).
    let mut http_lan_req = LanPeerRequest::post(
        server_node_id,
        lan_graphql_url,
        serde_json::to_vec(&json!({ "query": "{ shopItems { id label } }" })).unwrap(),
    );
    http_lan_req
        .headers
        .push(("content-type".to_owned(), "application/json".to_owned()));
    let (_peer, http_lan_resp) = Box::pin(lan_client.send(&mut cli_store, &http_lan_req))
        .await
        .expect("legacy HTTP/1.1 on same lan+pqc acceptor");
    assert_eq!(http_lan_resp.status, 200);
    let http_lan_val: Value = serde_json::from_slice(&http_lan_resp.body).unwrap();
    assert_eq!(http_lan_val["data"], expected_data);

    let _ = gateway.transport_controller().disable_all().await;
}

// spec: OPS-058, RUN-106, RUN-107, RUN-108, INV-01, INV-04, INV-09
#[cfg(all(feature = "embed-ipc", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_058_run_106_107_108_unix_gapb_pre_parse_fast_path_and_cedar_isolation() {
    Box::pin(ops_058_inner()).await;
}

#[cfg(all(feature = "embed-ipc", unix))]
async fn ops_058_inner() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state").join("context.db");
    fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
    let sock_path = dir.path().join("run").join("hub.sock");

    let cfg = m17_config(
        &sqlite_path,
        r#"
[gateway.response_cache]
enabled = true
max_entries = 1024
ttl_secs = 60

[gateway.fast_path]
operation_cache_enabled = true
operation_cache_max_entries = 1024
pre_parse_response_cache = true
"#,
    );

    let default_only_policy = r#"
        permit(
            principal,
            action in [Action::"Discover", Action::"Traverse"],
            resource
        ) when {
            principal.tenant == resource.tenant
        };
        permit(
            principal,
            action == Action::"Execute",
            resource
        ) when {
            principal.tenant == "default"
        };
    "#;
    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let gateway = EmbeddedGatewayBuilder::from_config(cfg)
        .with_branch(
            "shop",
            TrustTier::T0,
            shop_connector(Arc::clone(&upstream_calls), None),
        )
        .unwrap()
        .with_cedar_policy(default_only_policy)
        .unwrap()
        .build()
        .await
        .expect("build fast_path gateway");

    gateway
        .enable_local_ipc(LocalIpcModeConfig {
            enabled: true,
            unix_socket: Some(sock_path.display().to_string()),
            ..LocalIpcModeConfig::default()
        })
        .await
        .expect("enable local_ipc");

    let mut client = LocalIpcClient::connect_unix(&sock_path)
        .await
        .expect("connect UDS");
    let req = gap_core::traits::GraphqlRequest {
        query: Some("{ shopItems { id label } }".to_owned()),
        operation_name: None,
        variables: Map::new(),
        extensions: Map::new(),
    };
    let expected_data = json!({ "shopItems": [{ "id": "item-1", "label": "Widget" }] });
    let default_headers = vec![GapWireHeader {
        key: "authorization".to_owned(),
        value: format!("Bearer {API_KEY_DEFAULT}"),
    }];

    // First call populates OperationCache + pre-serialized ResponseCache (`RUN-107`, `RUN-108`).
    let r1 = client
        .execute_binary_with_headers(&req, default_headers.clone(), None)
        .await
        .expect("UDS GAPB call 1");
    assert!(r1.errors.is_empty());
    assert_eq!(r1.data, Some(expected_data.clone()));
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

    // Repeat call hits pre-parse ResponseCache (`upstream_calls` remains 1).
    let r2 = client
        .execute_binary_with_headers(&req, default_headers.clone(), None)
        .await
        .expect("UDS GAPB call 2");
    assert_eq!(r2.data, Some(expected_data.clone()));
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);
    let snap_gen = gateway.assembled().snapshot_handle.generation();
    let prom1 = gateway
        .assembled()
        .app_state
        .metrics
        .render_prometheus(snap_gen);
    assert!(
        prom1.contains(r#"gap_response_cache_total{result="hit"} 1"#),
        "expected 1 pre-parse ResponseCache hit, got:\n{prom1}"
    );

    // Different tenant caller (`other`) MUST NOT hit `default`'s cached entry (`INV-04`, `INV-09`).
    let other_headers = vec![GapWireHeader {
        key: "authorization".to_owned(),
        value: format!("Bearer {API_KEY_OTHER}"),
    }];
    let r_other = client
        .execute_binary_with_headers(&req, other_headers, None)
        .await
        .expect("UDS GAPB cross-tenant denial");
    assert!(
        !r_other.errors.is_empty(),
        "tenant `other` must be denied access to tenant `default` branch even on cached query: {r_other:?}"
    );
    assert!(r_other.data.is_none());

    // Pipelined & batched GAPB over the exact same UDS socket (`OPS-058`, `FED-029`).
    let piped = client
        .execute_binary_pipelined(vec![
            (req.clone(), default_headers.clone()),
            (req.clone(), default_headers.clone()),
        ])
        .await
        .expect("UDS GAPB pipelined");
    assert_eq!(piped.len(), 2);
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);
    let prom2 = gateway
        .assembled()
        .app_state
        .metrics
        .render_prometheus(snap_gen);
    assert!(
        prom2.contains(r#"gap_response_cache_total{result="hit"} 3"#),
        "expected 3 pre-parse ResponseCache hits after pipelining, got:\n{prom2}"
    );

    let batched = client
        .execute_binary_batch(vec![(req.clone(), default_headers), (req, Vec::new())])
        .await
        .expect("UDS GAPB batch");
    assert_eq!(batched.len(), 2);
    assert_eq!(batched[0].data, Some(expected_data));
    // Unauthenticated item 1 has no bearer token on UDS (UID owner allowed -> depends on anon/auth config).

    let _ = gateway.transport_controller().disable_all().await;
}

// spec: OPS-061
#[test]
fn ops_061_m17_release_benchmark_artifact_contract() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let results_dir = manifest_dir.join("../../bench/results/m17");
    let json_raw = fs::read_to_string(results_dir.join("m17_suites.json"))
        .expect("bench/results/m17/m17_suites.json must exist");
    let md_raw = fs::read_to_string(results_dir.join("README.md"))
        .expect("bench/results/m17/README.md must exist");

    let bundle: Value = serde_json::from_str(&json_raw).expect("valid m17_suites.json");
    assert_eq!(bundle["schema_version"], "gapbench-m17/v1");
    assert_eq!(bundle["m17_gates"]["all_m17_gates_pass"], json!(true));
    assert!(
        !bundle["ring_throughput_rows"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!bundle["audit_diamond_rows"].as_array().unwrap().is_empty());
    assert!(!bundle["fast_path_rows"].as_array().unwrap().is_empty());
    assert!(!bundle["ipc_gapb_rows"].as_array().unwrap().is_empty());
    assert!(
        !bundle["micro_batch_spmc_rows"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !bundle["thread_per_core_rows"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    for heading in [
        "ring_throughput",
        "audit_diamond",
        "fast_path_pipeline",
        "ipc_gapb_vs_ndjson",
        "micro_batch_and_spmc",
        "thread_per_core_http",
    ] {
        assert!(
            md_raw.contains(heading),
            "bench/results/m17/README.md missing `{heading}`"
        );
    }
}
