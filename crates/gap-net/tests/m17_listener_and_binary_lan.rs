//! Integration and unit tests for `gap-net::listener` (`OPS-060`) and `GAPB` binary Protobuf
//! pipelining/batching over `lan+pqc://` PQC TLS 1.3 tunnels (`FED-028`, `FED-029`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gap_core::clock::{ManualClock, Timestamp};
use gap_core::snapshot::TrustTier;
use gap_net::{
    LanPeerRequest, LanPqcAcceptor, LanPqcClient, LanPqcConfig, LanPqcConnector, LanPqcError,
    MAX_LAN_WIRE_FRAME_BYTES, TcpListenerOptions, bind_reuseport_shards, bind_tcp_listener,
    configure_accepted_tcp_stream, peek_is_gapb_magic, read_lan_wire_frame,
    sanitize_wire_request_headers, write_lan_wire_frame,
};
use gap_proto::wire::{
    GAPB_MAGIC, GAPB_VERSION_V1, GapWireBatchResponse, GapWireControl, GapWireError, GapWireFrame,
    GapWireHeader, GapWireRequest, GapWireResponse, gap_wire_frame::Payload,
};
use gap_sec::egress::{BlockedIpReason, EgressError, EgressGuard, EgressPolicy};
use gap_sec::pairing::{
    HybridPeerKeypair, LanTrustStore, PairingError, SasConfirmation, SasPairingRequest, derive_sas,
};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{CipherSuite, NamedGroup, ProtocolVersion};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn generate_test_server_cert(
    san_ip: &str,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let params = CertificateParams::new(vec![san_ip.to_owned()]).expect("cert params");
    let kp = KeyPair::generate().expect("keypair");
    let cert = params.self_signed(&kp).expect("self-signed");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(kp.serialize_der()).expect("key der");
    (vec![cert_der], key_der)
}

struct PairedLanNodes {
    client_kp: Arc<HybridPeerKeypair>,
    server_kp: Arc<HybridPeerKeypair>,
    client_store: LanTrustStore,
    server_store: LanTrustStore,
}

fn setup_paired_nodes(server_ip: IpAddr, server_port: u16) -> PairedLanNodes {
    let client_kp = Arc::new(HybridPeerKeypair::from_seed([0xb1; 32]).expect("client identity"));
    let server_kp = Arc::new(HybridPeerKeypair::from_seed([0xb2; 32]).expect("server identity"));
    let client_pk = client_kp.public_key().expect("client pk");
    let server_pk = server_kp.public_key().expect("server pk");
    let nonce = [0x42; 32];
    let now = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let sas = derive_sas(&client_pk, &server_pk, &nonce).expect("sas");

    let mut client_store = LanTrustStore::new_in_memory();
    let endpoint = format!("lan+pqc://{server_ip}:{server_port}");
    client_store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "peer-server",
                endpoint: &endpoint,
                pinned_ip: Some(server_ip),
                local_pk: &client_pk,
                remote_pk: &server_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Digits(sas.digits),
            },
            now,
        )
        .expect("client pairs server");

    let mut server_store = LanTrustStore::new_in_memory();
    server_store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "peer-client",
                endpoint: "lan+pqc://127.0.0.1:9444",
                pinned_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                local_pk: &server_pk,
                remote_pk: &client_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Mnemonic(sas.mnemonic),
            },
            now,
        )
        .expect("server pairs client");

    PairedLanNodes {
        client_kp,
        server_kp,
        client_store,
        server_store,
    }
}

fn build_lan_client(
    nodes: &PairedLanNodes,
    local_node_id: &str,
) -> LanPqcClient<gap_sec::egress::StdDnsResolver, ManualClock> {
    let egress_policy =
        EgressPolicy::for_offline_lan(true, ["127.0.0.0/8"], [IpAddr::V4(Ipv4Addr::LOCALHOST)])
            .expect("egress policy");
    let client_cfg =
        LanPqcConfig::new(local_node_id, Arc::clone(&nodes.client_kp)).expect("client cfg");
    let connector = LanPqcConnector::new(
        client_cfg,
        EgressGuard::new(egress_policy),
        ManualClock::new(1_700_000_010_000),
    )
    .expect("connector");
    LanPqcClient::new(connector)
}

fn wire_request(stream_id: u64, query: &str) -> GapWireRequest {
    GapWireRequest {
        stream_id,
        query: query.to_owned(),
        operation_name: String::new(),
        variables_json: Bytes::new(),
        extensions_json: Bytes::new(),
        idempotency_key: String::new(),
        headers: vec![
            GapWireHeader {
                key: "Authorization".to_owned(),
                value: "Bearer super-secret-caller-jwt".to_owned(),
            },
            GapWireHeader {
                key: "Proxy-Authorization".to_owned(),
                value: "Basic c2VjcmV0".to_owned(),
            },
            GapWireHeader {
                key: "Cookie".to_owned(),
                value: "session=leaked".to_owned(),
            },
            GapWireHeader {
                key: "X-API-Key".to_owned(),
                value: "secret-key".to_owned(),
            },
            GapWireHeader {
                key: "X-Gap-Bearer-Forwarded".to_owned(),
                value: "forbidden".to_owned(),
            },
            GapWireHeader {
                key: "X-Transport-Origin".to_owned(),
                value: "spoofed-origin".to_owned(),
            },
            GapWireHeader {
                key: "X-Custom-Meta".to_owned(),
                value: "  safe-value  ".to_owned(),
            },
        ],
        media_type: "application/graphql-response+json".to_owned(),
    }
}

// spec: OPS-060
#[tokio::test]
async fn listener_reuseport_shards_and_tcp_nodelay_work_end_to_end() {
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // Zero shards must fail closed with InvalidInput.
    let err = bind_reuseport_shards(loopback, 0, TcpListenerOptions::default())
        .expect_err("zero shards rejected");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Single listener bind respects backlog and reuse_port=false.
    let single = bind_tcp_listener(
        loopback,
        TcpListenerOptions {
            reuse_port: false,
            tcp_nodelay: true,
            backlog: 0, // clamped to >= 1
        },
    )
    .expect("bind single listener");
    assert_ne!(single.local_addr().expect("addr").port(), 0);
    drop(single);

    // Multi-shard SO_REUSEPORT bind resolves port 0 once and binds all 4 shards to the same addr.
    let (resolved, mut shards) = bind_reuseport_shards(loopback, 4, TcpListenerOptions::default())
        .expect("bind 4 SO_REUSEPORT shards");
    assert_eq!(shards.len(), 4);
    assert_ne!(resolved.port(), 0);
    for shard in &shards {
        assert_eq!(shard.local_addr().expect("shard addr"), resolved);
    }

    let l0 = shards.remove(0);
    let l1 = shards.remove(0);
    let l2 = shards.remove(0);
    let l3 = shards.remove(0);

    let srv = tokio::spawn(async move {
        let (mut stream, _) = tokio::select! {
            res = l0.accept() => res.expect("l0 accept"),
            res = l1.accept() => res.expect("l1 accept"),
            res = l2.accept() => res.expect("l2 accept"),
            res = l3.accept() => res.expect("l3 accept"),
        };
        configure_accepted_tcp_stream(&stream, true).expect("set TCP_NODELAY=true");
        assert!(stream.nodelay().expect("read nodelay"));
        configure_accepted_tcp_stream(&stream, false).expect("set TCP_NODELAY=false");
        assert!(!stream.nodelay().expect("read nodelay"));
        configure_accepted_tcp_stream(&stream, true).expect("restore TCP_NODELAY=true");

        let mut buf = [0_u8; 4];
        stream.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"PING");
        stream.write_all(b"PONG").await.expect("write pong");
    });

    let mut client = TcpStream::connect(resolved).await.expect("connect shard");
    configure_accepted_tcp_stream(&client, true).expect("client nodelay");
    client.write_all(b"PING").await.expect("write ping");
    let mut pong = [0_u8; 4];
    client.read_exact(&mut pong).await.expect("read pong");
    assert_eq!(&pong, b"PONG");
    srv.await.expect("server task");
}

// spec: FED-027, FED-028, INV-20
#[test]
fn sanitize_wire_request_headers_strips_credentials_stamps_hops_and_rejects_loops() {
    let req = wire_request(1, "{ health }");
    let clean = sanitize_wire_request_headers(&req, "node-a", 4).expect("sanitize");
    let keys: Vec<&str> = clean.iter().map(|h| h.key.as_str()).collect();
    assert!(!keys.contains(&"authorization"));
    assert!(!keys.contains(&"proxy-authorization"));
    assert!(!keys.contains(&"cookie"));
    assert!(!keys.contains(&"x-api-key"));
    assert!(!keys.contains(&"x-gap-bearer-forwarded"));
    assert!(!keys.contains(&"x-transport-origin"));
    assert!(clean.contains(&GapWireHeader {
        key: "x-gap-peer-id".to_owned(),
        value: "node-a".to_owned(),
    }));
    assert!(clean.contains(&GapWireHeader {
        key: "x-gap-trace-path".to_owned(),
        value: "node-a".to_owned(),
    }));
    assert!(clean.contains(&GapWireHeader {
        key: "x-gap-hop-count".to_owned(),
        value: "1".to_owned(),
    }));
    assert!(clean.contains(&GapWireHeader {
        key: "x-custom-meta".to_owned(),
        value: "safe-value".to_owned(),
    }));

    // Multi-hop append preserves existing trace and increments hop count.
    let mut hop_req = req.clone();
    hop_req.headers.push(GapWireHeader {
        key: "x-gap-trace-path".to_owned(),
        value: "node-0, node-1".to_owned(),
    });
    hop_req.headers.push(GapWireHeader {
        key: "x-gap-hop-count".to_owned(),
        value: "2".to_owned(),
    });
    let hop_clean = sanitize_wire_request_headers(&hop_req, "node-2", 4).expect("hop 3 ok");
    assert!(hop_clean.contains(&GapWireHeader {
        key: "x-gap-trace-path".to_owned(),
        value: "node-0,node-1,node-2".to_owned(),
    }));
    assert!(hop_clean.contains(&GapWireHeader {
        key: "x-gap-hop-count".to_owned(),
        value: "3".to_owned(),
    }));

    // Cycle detected if local_node_id is already in trace path.
    assert!(matches!(
        sanitize_wire_request_headers(&hop_req, "node-1", 4),
        Err(LanPqcError::LoopDetected { ref node_id, .. }) if node_id == "node-1"
    ));

    // Hop limit exceeded if upstream_hops >= max_hops.
    assert!(matches!(
        sanitize_wire_request_headers(&hop_req, "node-2", 2),
        Err(LanPqcError::HopLimitExceeded {
            hops: 2,
            max_hops: 2
        })
    ));

    // Malformed hop header fails closed.
    let mut bad_hop = req;
    bad_hop.headers.push(GapWireHeader {
        key: "x-gap-hop-count".to_owned(),
        value: "not-a-number".to_owned(),
    });
    assert!(matches!(
        sanitize_wire_request_headers(&bad_hop, "node-a", 4),
        Err(LanPqcError::PolicyViolation(_))
    ));
}

// spec: OPS-060, FED-028, FED-029
#[tokio::test]
async fn live_pqc_lan_auto_negotiates_gapb_pipelining_batch_and_http_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut nodes = setup_paired_nodes(addr.ip(), addr.port());

    let (certs, key) = generate_test_server_cert("127.0.0.1");
    let server_cfg =
        LanPqcConfig::new("peer-server", Arc::clone(&nodes.server_kp)).expect("server cfg");
    let acceptor = Arc::new(LanPqcAcceptor::new(server_cfg, certs, key).expect("acceptor"));
    let server_store = nodes.server_store.clone();

    // Serve 4 sequential connections:
    // (1) HTTP/1.1 (`peek_is_gapb_magic == false`),
    // (2) pipelined 3x GAPB requests (out-of-order responses),
    // (3) bounded GAPB batch request,
    // (4) Ping/Pong frame via `send_binary_frame`.
    let srv_task = tokio::spawn(async move {
        for conn_idx in 0..4 {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut store = server_store.clone();
            let accepted = acceptor.accept(tcp, &mut store).await.expect("pqc accept");
            assert_eq!(accepted.remote_peer.peer_id, "peer-client");
            assert_eq!(accepted.remote_peer.tls_protocol, ProtocolVersion::TLSv1_3);
            assert_eq!(
                accepted.remote_peer.key_exchange_group,
                Some(NamedGroup::X25519MLKEM768)
            );

            let mut buf_stream = BufReader::new(accepted.stream);
            let is_binary = peek_is_gapb_magic(&mut buf_stream)
                .await
                .expect("peek stream magic");

            if conn_idx == 0 {
                assert!(!is_binary, "HTTP/1.1 connection must NOT match GAPB magic");
                let mut req_buf = Vec::new();
                let mut tmp = [0_u8; 2048];
                loop {
                    let n = buf_stream.read(&mut tmp).await.expect("read http");
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.ends_with(b"hi") {
                        break;
                    }
                }
                buf_stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhttp-ok")
                    .await
                    .expect("write http resp");
                buf_stream.flush().await.expect("flush http");
            } else if conn_idx == 1 {
                assert!(is_binary, "pipelined connection must match GAPB magic");
                let mut reqs = Vec::with_capacity(3);
                for _ in 0..3 {
                    let frame = read_lan_wire_frame(&mut buf_stream, MAX_LAN_WIRE_FRAME_BYTES)
                        .await
                        .expect("read pipelined req");
                    let Some(Payload::Request(req)) = frame.payload else {
                        panic!("expected Payload::Request");
                    };
                    // Verify zero caller credentials leaked and INV-20 headers stamped!
                    for h in &req.headers {
                        assert_ne!(h.key, "authorization");
                        assert_ne!(h.key, "proxy-authorization");
                        assert_ne!(h.key, "cookie");
                        assert_ne!(h.key, "x-api-key");
                        assert_ne!(h.key, "x-gap-bearer-forwarded");
                        assert_ne!(h.key, "x-transport-origin");
                    }
                    assert!(
                        req.headers
                            .iter()
                            .any(|h| h.key == "x-gap-peer-id" && h.value == "peer-client")
                    );
                    assert!(
                        req.headers
                            .iter()
                            .any(|h| h.key == "x-gap-trace-path" && h.value == "peer-client")
                    );
                    assert!(
                        req.headers
                            .iter()
                            .any(|h| h.key == "x-gap-hop-count" && h.value == "1")
                    );
                    assert!(
                        req.headers
                            .iter()
                            .any(|h| h.key == "x-custom-meta" && h.value == "safe-value")
                    );
                    reqs.push(req);
                }

                // Respond intentionally out-of-order [2, 0, 1] to verify stream_id correlation!
                for idx in [2_usize, 0, 1] {
                    let req = &reqs[idx];
                    let resp = GapWireFrame {
                        payload: Some(Payload::Response(GapWireResponse {
                            stream_id: req.stream_id,
                            status_code: 200,
                            body_json: Bytes::from(format!("{{\"stream\":{}}}", req.stream_id)),
                            content_type: "application/graphql-response+json".to_owned(),
                            cache_hit: req.stream_id == 102,
                        })),
                    };
                    write_lan_wire_frame(&mut buf_stream, &resp, MAX_LAN_WIRE_FRAME_BYTES)
                        .await
                        .expect("write pipelined resp");
                }
            } else if conn_idx == 2 {
                assert!(is_binary, "batch connection must match GAPB magic");
                let frame = read_lan_wire_frame(&mut buf_stream, MAX_LAN_WIRE_FRAME_BYTES)
                    .await
                    .expect("read batch req");
                let Some(Payload::BatchRequest(batch)) = frame.payload else {
                    panic!("expected Payload::BatchRequest");
                };
                assert_eq!(batch.batch_id, 9001);
                assert_eq!(batch.requests.len(), 2);

                let mut seen_tenants = HashSet::new();
                let mut responses = Vec::with_capacity(2);
                for req in &batch.requests {
                    assert!(!req.headers.iter().any(|h| h.key == "authorization"));
                    let tenant_hdr = req
                        .headers
                        .iter()
                        .find(|h| h.key == "x-sub-tenant")
                        .expect("distinct sub-request metadata")
                        .value
                        .clone();
                    seen_tenants.insert(tenant_hdr.clone());
                    responses.push(GapWireResponse {
                        stream_id: req.stream_id,
                        status_code: 200,
                        body_json: Bytes::from(format!("{{\"sub\":\"{tenant_hdr}\"}}")),
                        content_type: "application/graphql-response+json".to_owned(),
                        cache_hit: false,
                    });
                }
                assert_eq!(seen_tenants.len(), 2);

                let batch_resp = GapWireFrame {
                    payload: Some(Payload::BatchResponse(GapWireBatchResponse {
                        batch_id: batch.batch_id,
                        responses,
                    })),
                };
                write_lan_wire_frame(&mut buf_stream, &batch_resp, MAX_LAN_WIRE_FRAME_BYTES)
                    .await
                    .expect("write batch resp");
            } else {
                assert!(is_binary, "ping frame must match GAPB magic");
                let frame = read_lan_wire_frame(&mut buf_stream, MAX_LAN_WIRE_FRAME_BYTES)
                    .await
                    .expect("read ping");
                let Some(Payload::Ping(ctrl)) = frame.payload else {
                    panic!("expected Ping");
                };
                let pong = GapWireFrame {
                    payload: Some(Payload::Pong(GapWireControl { nonce: ctrl.nonce })),
                };
                write_lan_wire_frame(&mut buf_stream, &pong, MAX_LAN_WIRE_FRAME_BYTES)
                    .await
                    .expect("write pong");
            }
        }
    });

    let client = build_lan_client(&nodes, "peer-client");
    let endpoint_url = format!("lan+pqc://127.0.0.1:{}/graphql", addr.port());

    // 1. Existing HTTP/1.1 path remains 100% compatible.
    let http_req = LanPeerRequest::post("peer-server", &endpoint_url, b"hi".to_vec());
    let (_, http_resp) = client
        .send(&mut nodes.client_store, &http_req)
        .await
        .expect("HTTP/1.1 over lan+pqc works");
    assert_eq!(http_resp.status, 200);
    assert_eq!(http_resp.body, b"http-ok");

    // 2. Pipelined binary requests correlated cleanly across out-of-order responses.
    let pipelined_reqs = vec![
        wire_request(101, "{ a }"),
        wire_request(102, "{ b }"),
        wire_request(103, "{ c }"),
    ];
    let (verified, pipe_resps) = client
        .send_binary_pipelined(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            pipelined_reqs,
            MAX_LAN_WIRE_FRAME_BYTES,
        )
        .await
        .expect("binary pipelining succeeds");
    assert_eq!(verified.peer_id, "peer-server");
    assert_eq!(verified.trust_tier, TrustTier::T2);
    assert_eq!(
        verified.key_exchange_group,
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(matches!(
        verified.cipher_suite,
        CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    ));
    assert_eq!(pipe_resps.len(), 3);
    assert_eq!(pipe_resps[0].stream_id, 101);
    assert_eq!(pipe_resps[0].body_json.as_ref(), br#"{"stream":101}"#);
    assert!(!pipe_resps[0].cache_hit);
    assert_eq!(pipe_resps[1].stream_id, 102);
    assert!(pipe_resps[1].cache_hit);
    assert_eq!(pipe_resps[2].stream_id, 103);

    // 3. Bounded binary batch with per-sub-request metadata isolation.
    let mut b1 = wire_request(201, "{ q1 }");
    b1.headers.push(GapWireHeader {
        key: "X-Sub-Tenant".to_owned(),
        value: "tenant-alpha".to_owned(),
    });
    let mut b2 = wire_request(202, "{ q2 }");
    b2.headers.push(GapWireHeader {
        key: "X-Sub-Tenant".to_owned(),
        value: "tenant-beta".to_owned(),
    });
    let (_, batch_resp) = client
        .send_binary_batch(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            9001,
            vec![b1, b2],
            MAX_LAN_WIRE_FRAME_BYTES,
        )
        .await
        .expect("binary batch succeeds");
    assert_eq!(batch_resp.batch_id, 9001);
    assert_eq!(batch_resp.responses.len(), 2);
    assert_eq!(
        batch_resp.responses[0].body_json.as_ref(),
        br#"{"sub":"tenant-alpha"}"#
    );
    assert_eq!(
        batch_resp.responses[1].body_json.as_ref(),
        br#"{"sub":"tenant-beta"}"#
    );

    // 4. Direct connection `send_binary_frame` Ping -> Pong.
    let mut conn = client
        .connector()
        .connect(&mut nodes.client_store, "peer-server", &endpoint_url)
        .await
        .expect("connect");
    let pong_frame = conn
        .send_binary_frame(
            &GapWireFrame {
                payload: Some(Payload::Ping(GapWireControl { nonce: 777 })),
            },
            MAX_LAN_WIRE_FRAME_BYTES,
            Duration::from_secs(5),
        )
        .await
        .expect("ping pong");
    assert_eq!(
        pong_frame.payload,
        Some(Payload::Pong(GapWireControl { nonce: 777 }))
    );

    srv_task.await.expect("server task clean");
}

// spec: FED-028, FED-029, INV-20
#[tokio::test]
async fn binary_lan_fails_closed_on_loops_uri_egress_eof_mismatches_and_oversized_frames() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut nodes = setup_paired_nodes(addr.ip(), addr.port());
    let client = build_lan_client(&nodes, "peer-client");
    let endpoint_url = format!("lan+pqc://127.0.0.1:{}/graphql", addr.port());

    // 1. Pre-dial validation failures (no accept required on server).
    // 1a. Loop with self (`peer-client` in trace) or target (`peer-server` in trace).
    let mut loop_req = wire_request(1, "{ a }");
    loop_req.headers.push(GapWireHeader {
        key: "x-gap-trace-path".to_owned(),
        value: "origin-node, peer-client".to_owned(),
    });
    assert!(matches!(
        client
            .send_binary_pipelined(
                &mut nodes.client_store,
                "peer-server",
                &endpoint_url,
                vec![loop_req],
                MAX_LAN_WIRE_FRAME_BYTES,
            )
            .await,
        Err(LanPqcError::LoopDetected { .. })
    ));

    let mut target_loop_req = wire_request(1, "{ a }");
    target_loop_req.headers.push(GapWireHeader {
        key: "x-gap-trace-path".to_owned(),
        value: "peer-server".to_owned(),
    });
    assert!(matches!(
        client
            .send_binary_batch(
                &mut nodes.client_store,
                "peer-server",
                &endpoint_url,
                1,
                vec![target_loop_req],
                MAX_LAN_WIRE_FRAME_BYTES,
            )
            .await,
        Err(LanPqcError::LoopDetected { .. })
    ));

    // 1b. Duplicate stream_id in pipelined batch fails before dial.
    assert!(matches!(
        client
            .send_binary_pipelined(
                &mut nodes.client_store,
                "peer-server",
                &endpoint_url,
                vec![wire_request(5, "{ a }"), wire_request(5, "{ b }")],
                MAX_LAN_WIRE_FRAME_BYTES,
            )
            .await,
        Err(LanPqcError::PolicyViolation(_))
    ));

    // 1c. Invalid EndpointUri fails closed before dial.
    for bad_uri in [
        "lan+pqc://127.0.0.1:9444/../etc",
        "lan+pqc://user:pass@127.0.0.1:9444/graphql",
        "http://127.0.0.1:9444/graphql",
    ] {
        assert!(matches!(
            client
                .send_binary_pipelined(
                    &mut nodes.client_store,
                    "peer-server",
                    bad_uri,
                    vec![wire_request(1, "{ a }")],
                    MAX_LAN_WIRE_FRAME_BYTES,
                )
                .await,
            Err(LanPqcError::PolicyViolation(_))
        ));
    }

    // 1d. IMDS blocked by EgressGuard.
    assert!(matches!(
        client
            .send_binary_batch(
                &mut nodes.client_store,
                "peer-server",
                "lan+pqc://169.254.169.254:9444/latest/meta-data/",
                1,
                vec![wire_request(1, "{ a }")],
                MAX_LAN_WIRE_FRAME_BYTES,
            )
            .await,
        Err(LanPqcError::EgressDenied(EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        }))
    ));

    // 1e. Request exceeding max_frame_bytes fails closed before dial.
    assert!(matches!(
        client
            .send_binary_pipelined(
                &mut nodes.client_store,
                "peer-server",
                &endpoint_url,
                vec![wire_request(1, "{ a }")],
                8,
            )
            .await,
        Err(LanPqcError::PolicyViolation(_))
    ));

    // 2. Live server-side failure modes:
    // (a) unexpected EOF after 1 of 2 pipelined responses
    // (b) mismatched stream_id on pipelined response
    // (c) mismatched batch_id on batch response
    // (d) oversized response header (> cap)
    // (e) explicit GapWireError frame returned by peer
    let (certs, key) = generate_test_server_cert("127.0.0.1");
    let server_cfg =
        LanPqcConfig::new("peer-server", Arc::clone(&nodes.server_kp)).expect("server cfg");
    let acceptor = Arc::new(LanPqcAcceptor::new(server_cfg, certs, key).expect("acceptor"));
    let server_store = nodes.server_store.clone();

    let srv = tokio::spawn(async move {
        for case in 0..5 {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut store = server_store.clone();
            let mut accepted = acceptor.accept(tcp, &mut store).await.expect("pqc accept");
            let _ = read_lan_wire_frame(&mut accepted.stream, MAX_LAN_WIRE_FRAME_BYTES).await;

            match case {
                0 => {
                    // Read 2nd pipelined req then write only 1 response and drop stream (EOF).
                    let _ =
                        read_lan_wire_frame(&mut accepted.stream, MAX_LAN_WIRE_FRAME_BYTES).await;
                    let r1 = GapWireFrame {
                        payload: Some(Payload::Response(GapWireResponse {
                            stream_id: 1,
                            status_code: 200,
                            body_json: Bytes::from_static(b"{}"),
                            content_type: "application/json".to_owned(),
                            cache_hit: false,
                        })),
                    };
                    let _ =
                        write_lan_wire_frame(&mut accepted.stream, &r1, MAX_LAN_WIRE_FRAME_BYTES)
                            .await;
                    let _ = accepted.stream.shutdown().await;
                }
                1 => {
                    // Wrong stream_id (999 instead of 10).
                    let bad = GapWireFrame {
                        payload: Some(Payload::Response(GapWireResponse {
                            stream_id: 999,
                            status_code: 200,
                            body_json: Bytes::from_static(b"{}"),
                            content_type: "application/json".to_owned(),
                            cache_hit: false,
                        })),
                    };
                    let _ =
                        write_lan_wire_frame(&mut accepted.stream, &bad, MAX_LAN_WIRE_FRAME_BYTES)
                            .await;
                }
                2 => {
                    // Wrong batch_id (888 instead of 77).
                    let bad_batch = GapWireFrame {
                        payload: Some(Payload::BatchResponse(GapWireBatchResponse {
                            batch_id: 888,
                            responses: vec![GapWireResponse {
                                stream_id: 1,
                                status_code: 200,
                                body_json: Bytes::from_static(b"{}"),
                                content_type: "application/json".to_owned(),
                                cache_hit: false,
                            }],
                        })),
                    };
                    let _ = write_lan_wire_frame(
                        &mut accepted.stream,
                        &bad_batch,
                        MAX_LAN_WIRE_FRAME_BYTES,
                    )
                    .await;
                }
                3 => {
                    // Send a frame with payload_len exceeding client's 128-byte cap (say 256 bytes).
                    let mut raw = Vec::new();
                    raw.extend_from_slice(&GAPB_MAGIC);
                    raw.push(GAPB_VERSION_V1);
                    raw.push(0);
                    raw.extend_from_slice(&(256_u32).to_be_bytes());
                    raw.resize(10 + 256, 0xaa);
                    let _ = accepted.stream.write_all(&raw).await;
                    let _ = accepted.stream.flush().await;
                }
                _ => {
                    // Explicit GapWireError frame fails closed on pipelined client.
                    let err_frame = GapWireFrame {
                        payload: Some(Payload::Error(GapWireError {
                            stream_id: 1,
                            status_code: 403,
                            code: "FORBIDDEN".to_owned(),
                            message: "peer policy denied".to_owned(),
                        })),
                    };
                    let _ = write_lan_wire_frame(
                        &mut accepted.stream,
                        &err_frame,
                        MAX_LAN_WIRE_FRAME_BYTES,
                    )
                    .await;
                }
            }
        }
    });

    // Case 0: EOF after 1 of 2 responses.
    let eof_err = client
        .send_binary_pipelined(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            vec![wire_request(1, "{ a }"), wire_request(2, "{ b }")],
            MAX_LAN_WIRE_FRAME_BYTES,
        )
        .await
        .expect_err("truncated pipeline must fail closed");
    assert!(matches!(eof_err, LanPqcError::Io(_)));

    // Case 1: Mismatched stream_id.
    let mismatch_err = client
        .send_binary_pipelined(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            vec![wire_request(10, "{ a }")],
            MAX_LAN_WIRE_FRAME_BYTES,
        )
        .await
        .expect_err("mismatched stream_id must fail closed");
    assert!(matches!(mismatch_err, LanPqcError::Io(_)));

    // Case 2: Mismatched batch_id.
    let batch_err = client
        .send_binary_batch(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            77,
            vec![wire_request(1, "{ a }")],
            MAX_LAN_WIRE_FRAME_BYTES,
        )
        .await
        .expect_err("mismatched batch_id must fail closed");
    assert!(matches!(batch_err, LanPqcError::Io(_)));

    // Case 3: Oversized response rejected by client frame cap (128 bytes).
    let mut small_req = GapWireRequest {
        stream_id: 1,
        query: "{ x }".to_owned(),
        ..Default::default()
    };
    small_req.headers.clear();
    let oversized_err = client
        .send_binary_pipelined(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            vec![small_req],
            128,
        )
        .await
        .expect_err("oversized server frame must fail closed");
    assert!(matches!(oversized_err, LanPqcError::PolicyViolation(_)));

    // Case 4: Explicit GapWireError frame fails closed cleanly.
    let err_frame = client
        .send_binary_pipelined(
            &mut nodes.client_store,
            "peer-server",
            &endpoint_url,
            vec![wire_request(1, "{ a }")],
            MAX_LAN_WIRE_FRAME_BYTES,
        )
        .await
        .expect_err("GapWireError frame must fail closed");
    assert!(matches!(err_frame, LanPqcError::Io(ref m) if m.contains("FORBIDDEN")));

    // Revoked peer refuses binary RPC immediately.
    nodes
        .client_store
        .revoke("peer-server")
        .expect("revoke peer");
    assert!(matches!(
        client
            .send_binary_pipelined(
                &mut nodes.client_store,
                "peer-server",
                &endpoint_url,
                vec![wire_request(1, "{ a }")],
                MAX_LAN_WIRE_FRAME_BYTES,
            )
            .await,
        Err(LanPqcError::Pairing(PairingError::UnknownPeer(_)))
    ));

    srv.await.expect("srv clean");
}
