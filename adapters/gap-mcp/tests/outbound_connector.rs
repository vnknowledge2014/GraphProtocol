//! Integration tests of the outbound MCP connector (`WP-M1-09`): both eras, both transports, no sockets, no child processes.

mod outbound;

// spec: SEC-075, TM-06
#[tokio::test]
async fn outbound_reqwest_post_blocks_ssrf_metadata_rfc1918_and_unallowed_loopback_with_zero_connects()
 {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use gap_mcp::outbound::transport::http::{HttpConfigError, ReqwestPost};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let srv = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let blocked_cases = [
        ("http://169.254.169.254/latest/meta-data/", false),
        ("http://169.254.169.254/latest/meta-data/", true),
        ("http://[fd00:ec2::254]/latest/meta-data/", true),
        ("http://[::ffff:169.254.169.254]/mcp", true),
        ("http://metadata.google.internal/computeMetadata/v1/", true),
        ("http://10.0.0.5/mcp", false),
        ("http://10.0.0.5/mcp", true),
        ("http://192.168.1.10/mcp", true),
        ("http://2130706433/mcp", true),
        ("http://0177.0.0.1/mcp", true),
        ("http://0x7f000001/mcp", true),
    ];

    for (url, allow_insecure) in blocked_cases {
        let err = ReqwestPost::new(url, None, allow_insecure)
            .expect_err("SSRF target must be rejected by EgressGuard");
        assert_eq!(err, HttpConfigError::EgressDenied, "url={url}");
    }

    let loopback_url = format!("http://{addr}/mcp");
    assert_eq!(
        ReqwestPost::new(&loopback_url, None, false).expect_err("unallowed loopback"),
        HttpConfigError::EgressDenied
    );
    let localhost_url = format!("http://localhost:{}/mcp", addr.port());
    assert_eq!(
        ReqwestPost::new(&localhost_url, None, false).expect_err("unallowed localhost"),
        HttpConfigError::EgressDenied
    );

    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "EgressGuard must reject before any TCP connect attempt"
    );
    srv.abort();
}

// spec: SEC-075, SEC-076, TM-06
#[tokio::test]
async fn outbound_reqwest_post_pins_dns_and_blocks_rebinding_while_allowing_allowlisted_servers() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use gap_mcp::outbound::transport::http::{HttpConfigError, HttpTransport, ReqwestPost};
    use gap_mcp::outbound::{McpConfig, McpConnector};
    use gap_ngc_sdk::connector::Connector as _;
    use gap_proto::ngc::v1::DescribeRequest;
    use gap_sec::egress::{AllowRule, EgressGuard, EgressPolicy, SequenceResolver};
    use serde_json::{Value, json};
    use tokio::sync::Mutex;
    use tokio::time::Instant;

    let seen_hosts = Arc::new(Mutex::new(Vec::<String>::new()));
    let app = axum::Router::new()
        .route(
            "/mcp",
            axum::routing::post(
                |State(hosts): State<Arc<Mutex<Vec<String>>>>,
                 headers: HeaderMap,
                 body: axum::body::Bytes| async move {
                    if let Some(h) = headers
                        .get(axum::http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                    {
                        hosts.lock().await.push(h.to_owned());
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    let result = match method {
                        "server/discover" => json!({
                            "resultType": "complete",
                            "protocolVersion": "2026-07-28",
                            "capabilities": { "tools": {}, "resources": {} },
                            "serverInfo": { "name": "mock-mcp", "version": "1.0" }
                        }),
                        "tools/list" => json!({
                            "resultType": "complete",
                            "tools": [{
                                "name": "ping",
                                "description": "Ping tool",
                                "inputSchema": { "type": "object", "properties": {} }
                            }]
                        }),
                        "resources/list" => json!({
                            "resultType": "complete",
                            "resources": []
                        }),
                        _ => json!({ "resultType": "complete" }),
                    };
                    axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                        .into_response()
                },
            ),
        )
        .with_state(Arc::clone(&seen_hosts));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Explicitly allowlisted local server succeeds end-to-end.
    let allow_client = ReqwestPost::new_with_egress_allow(
        &format!("http://{addr}/mcp"),
        None,
        true,
        &["127.0.0.1".to_owned()],
    )
    .expect("allowlisted loopback client");
    let conn = McpConnector::new(
        Arc::new(HttpTransport::new(allow_client, 1 << 20)),
        McpConfig::default(),
    )
    .expect("connector");
    let desc = conn
        .describe(
            DescribeRequest::default(),
            gap_ngc_sdk::connector::CallScope::for_test(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("allowlisted describe succeeds");
    assert_eq!(desc.description.expect("desc").operations.len(), 1);

    // 2. DNS pinning: Lookup #1 resolves `mcp.example.com` -> allowlisted 127.0.0.1:<port>.
    //    `ReqwestPost` pins that resolved SocketAddr so requests never trigger Lookup #2
    //    (which would rebind to 169.254.169.254), while preserving the `Host` header.
    let mut policy = EgressPolicy::default();
    policy
        .allow_insecure_http_hosts
        .push("mcp.example.com".to_owned());
    policy
        .allow_rules
        .push(AllowRule::parse("127.0.0.1/32").expect("cidr"));
    let resolver = Arc::new(SequenceResolver::new(vec![
        vec![SocketAddr::from(([127, 0, 0, 1], addr.port()))],
        vec![SocketAddr::from(([169, 254, 169, 254], addr.port()))],
    ]));
    let guard = EgressGuard::with_resolver(policy, Arc::clone(&resolver));

    let pinned_url = format!("http://mcp.example.com:{}/mcp", addr.port());
    let pinned_client =
        ReqwestPost::new_with_egress(&pinned_url, None, true, &guard).expect("pinned client");
    let pinned_conn = McpConnector::new(
        Arc::new(HttpTransport::new(pinned_client, 1 << 20)),
        McpConfig::default(),
    )
    .expect("pinned connector");
    let pinned_desc = pinned_conn
        .describe(
            DescribeRequest::default(),
            gap_ngc_sdk::connector::CallScope::for_test(Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect("pinned describe succeeds without triggering rebinding lookup");
    assert_eq!(pinned_desc.description.expect("desc").operations.len(), 1);

    let hosts = seen_hosts.lock().await.clone();
    let expected_host = format!("mcp.example.com:{}", addr.port());
    assert!(
        hosts.iter().any(|h| h == &expected_host),
        "expected preserved Host header `{expected_host}`, got {hosts:?}"
    );

    // Next fresh resolution hits Lookup #2 (169.254.169.254) -> rejected with EgressDenied.
    assert_eq!(
        ReqwestPost::new_with_egress(&pinned_url, None, true, &guard)
            .expect_err("rebound metadata IP must fail"),
        HttpConfigError::EgressDenied
    );

    // 3. `localhost` resolving to non-loopback RFC 1918 IP is blocked even with allow_insecure=true.
    let localhost_policy = EgressPolicy::default().with_local_dev_http_host("localhost");
    let poisoned_localhost = EgressGuard::with_resolver(
        localhost_policy,
        SequenceResolver::new(vec![vec![SocketAddr::from(([10, 0, 0, 5], 8080))]]),
    );
    assert_eq!(
        ReqwestPost::new_with_egress("http://localhost:8080/mcp", None, true, &poisoned_localhost)
            .expect_err("poisoned localhost -> 10.0.0.5 must be blocked"),
        HttpConfigError::EgressDenied
    );

    srv.abort();
}

// spec: CMP-010, INV-15
#[tokio::test]
async fn outbound_reqwest_delete_fails_closed_and_both_methods_enforce_single_authorization_header()
{
    use std::sync::Arc;
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use gap_core::secret::SecretString;
    use gap_mcp::outbound::error::McpError;
    use gap_mcp::outbound::transport::http::{HttpPost, HttpRequest, ReqwestPost};
    use tokio::sync::Mutex;

    type SeenAuthLog = Arc<Mutex<Vec<(String, Vec<String>)>>>;
    let seen_auth: SeenAuthLog = Arc::new(Mutex::new(Vec::new()));
    let app = axum::Router::new()
        .route(
            "/mcp",
            axum::routing::post(
                |State(log): State<SeenAuthLog>, headers: HeaderMap| async move {
                    let vals = headers
                        .get_all(axum::http::header::AUTHORIZATION)
                        .iter()
                        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                        .collect();
                    log.lock().await.push(("POST".to_owned(), vals));
                    axum::http::StatusCode::OK.into_response()
                },
            )
            .delete(
                |State(log): State<SeenAuthLog>, headers: HeaderMap| async move {
                    let vals = headers
                        .get_all(axum::http::header::AUTHORIZATION)
                        .iter()
                        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
                        .collect();
                    log.lock().await.push(("DELETE".to_owned(), vals));
                    axum::http::StatusCode::NO_CONTENT.into_response()
                },
            ),
        )
        .with_state(Arc::clone(&seen_auth));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let url = format!("http://{addr}/mcp");

    // 1. ReqwestPost::delete fails closed on invalid bearer, invalid header name, and invalid header value.
    let bad_bearer = ReqwestPost::new_with_egress_allow(
        &url,
        Some(SecretString::new("bad\ntoken".to_owned())),
        true,
        &["127.0.0.1".to_owned()],
    )
    .expect("construct client");
    assert_eq!(
        bad_bearer.delete(vec![]).await.expect_err("invalid bearer"),
        McpError::Protocol("invalid bearer token")
    );

    let ok_client = ReqwestPost::new_with_egress_allow(
        &url,
        Some(SecretString::new("real-secret-token".to_owned())),
        true,
        &["127.0.0.1".to_owned()],
    )
    .expect("construct client");
    assert_eq!(
        ok_client
            .delete(vec![("bad header name".to_owned(), "v".to_owned())])
            .await
            .expect_err("invalid header name"),
        McpError::Protocol("invalid header name")
    );
    assert_eq!(
        ok_client
            .delete(vec![("x-test".to_owned(), "bad\nval".to_owned())])
            .await
            .expect_err("invalid header value"),
        McpError::Protocol("invalid header value")
    );
    assert!(
        seen_auth.lock().await.is_empty(),
        "failed validation must send 0 HTTP requests"
    );

    // 2. Both POST and DELETE strip caller Authorization headers and emit exactly one Authorization header.
    let caller_headers = vec![
        ("Authorization".to_owned(), "Bearer attacker-1".to_owned()),
        ("authorization".to_owned(), "Bearer attacker-2".to_owned()),
        ("x-custom".to_owned(), "ok".to_owned()),
    ];
    let reply = ok_client
        .post(HttpRequest {
            headers: caller_headers.clone(),
            body: b"{}".to_vec(),
            timeout: Duration::from_secs(5),
        })
        .await
        .expect("post succeeds");
    assert_eq!(reply.status, 200);

    let del_status = ok_client
        .delete(caller_headers)
        .await
        .expect("delete succeeds");
    assert_eq!(del_status, 204);

    let recorded = seen_auth.lock().await.clone();
    assert_eq!(
        recorded,
        vec![
            (
                "POST".to_owned(),
                vec!["Bearer real-secret-token".to_owned()]
            ),
            (
                "DELETE".to_owned(),
                vec!["Bearer real-secret-token".to_owned()]
            ),
        ]
    );

    srv.abort();
}
