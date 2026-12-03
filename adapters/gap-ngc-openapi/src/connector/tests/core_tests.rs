//! Core OpenAPI connector tests (describe, auth, errors, retries, pagination, foreach, deadlines).

use super::*;

// spec: NGC-010, NGC-012, NGC-013, CMP-030, CMP-031
#[tokio::test]
async fn describe_is_stable_honors_known_spec_hash_and_never_uses_document_servers() {
    let doc_with_hijack_server = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "ServerHijackCheck", "version": "1.0.0" },
        "servers": [{ "url": "http://10.99.99.99:9999/hijack" }],
        "paths": {
            "/items/{id}": {
                "get": {
                    "operationId": "getItem",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": { "application/json": { "schema": { "type": "object", "properties": { "id": { "type": "integer" } } } } }
                        }
                    }
                }
            }
        }
    }))
    .expect("serialize doc");

    let creds = StaticCredentialSource::new().with_secret("api_tok", "s3cr3t-loopback-only");
    let cfg = OpenApiConfig {
        base_url: "http://127.0.0.1:18080/v2".to_owned(),
        auth: AuthConfig::Bearer {
            credential: "api_tok".to_owned(),
        },
        allow_insecure_upstream: false,
        ..OpenApiConfig::default()
    };
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &doc_with_hijack_server,
        cfg,
        &creds,
        Arc::clone(&fixture),
    )
    .expect("build connector");

    // `servers[]` is recorded in the extraction report and NEVER replaces `config.base_url`.
    assert_eq!(
        conn.base_url().as_url().as_str(),
        "http://127.0.0.1:18080/v2"
    );
    assert_eq!(
        conn.extraction_report().servers,
        vec!["http://10.99.99.99:9999/hijack".to_owned()]
    );

    // `https://` base_url is refused fail-closed even on `from_document_bytes`.
    let https_err = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            base_url: "https://127.0.0.1:8443".to_owned(),
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::new(FixtureService::new()),
    )
    .expect_err("https must be refused");
    assert!(matches!(
        https_err,
        ConnectorBuildError::Auth(AuthError::TlsUnsupported)
    ));

    let shop_conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::new(FixtureService::new()),
    )
    .expect("build shop connector");

    let d1 = shop_conn
        .describe(
            DescribeRequest {
                known_spec_hash: String::new(),
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("describe 1");
    let d2 = shop_conn
        .describe(
            DescribeRequest {
                known_spec_hash: String::new(),
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("describe 2");
    assert!(!d1.not_modified);
    assert_eq!(d1, d2);

    let desc = d1.description.expect("description present");
    gap_ql::schema::with_gap_builtins(&desc.schema_sdl).expect("valid branch SDL");
    assert!(desc.capabilities.as_ref().expect("caps").foreach_batch);
    assert_eq!(desc.limits.as_ref().expect("limits").max_batch_size, 50);

    let not_mod = shop_conn
        .describe(
            DescribeRequest {
                known_spec_hash: desc.spec_hash.clone(),
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("describe known hash");
    assert!(not_mod.not_modified);
    assert!(not_mod.description.is_none());

    let stale = shop_conn
        .describe(
            DescribeRequest {
                known_spec_hash: "stale-hash".to_owned(),
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("describe stale hash");
    assert!(!stale.not_modified);
    assert!(stale.description.is_some());

    // Unadvertised Mutate defaults to UNIMPLEMENTED (even for dry_run).
    let mut_err = shop_conn
        .mutate(
            MutateRequest {
                operation: "create_order".to_owned(),
                dry_run: true,
                ..MutateRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect_err("mutate unimplemented");
    assert_eq!(mut_err.code, NgcErrorCode::Unimplemented);
}

// spec: CMP-030, CMP-031, INV-15, NGC-061
#[tokio::test]
async fn auth_modes_reach_upstream_once_and_never_leak_to_debug_logs_or_errors() {
    let canary = "CANARY_ULTRA_SECRET_TOKEN_987654";
    let creds = StaticCredentialSource::new().with_secret("vault_key", canary);

    let modes = [
        (
            AuthConfig::Bearer {
                credential: "vault_key".to_owned(),
            },
            Some(("authorization", format!("Bearer {canary}"))),
            None,
        ),
        (
            AuthConfig::ApiKey {
                location: ApiKeyLocation::Header,
                name: "X-Shop-Key".to_owned(),
                credential: "vault_key".to_owned(),
            },
            Some(("x-shop-key", canary.to_owned())),
            None,
        ),
        (
            AuthConfig::ApiKey {
                location: ApiKeyLocation::Query,
                name: "api_key".to_owned(),
                credential: "vault_key".to_owned(),
            },
            None,
            Some(format!("api_key={canary}")),
        ),
        (
            AuthConfig::Basic {
                user: "svc".to_owned(),
                credential: "vault_key".to_owned(),
            },
            Some((
                "authorization",
                format!(
                    "Basic {}",
                    crate::auth::encode_base64(format!("svc:{canary}").as_bytes())
                ),
            )),
            None,
        ),
    ];

    let captured_logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = LogCollector {
        next_id: AtomicU64::new(1),
        events: Arc::clone(&captured_logs),
    };
    let _guard = tracing::subscriber::set_default(subscriber);

    for (auth_cfg, expected_header, expected_query) in modes {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                base_url: "http://127.0.0.1:8080".to_owned(),
                auth: auth_cfg,
                ..OpenApiConfig::default()
            },
            &creds,
            Arc::clone(&fixture),
        )
        .expect("build connector");

        assert!(!format!("{conn:?}").contains(canary));

        // 1. Successful call: secret reaches upstream once (and OpenAPI `Authorization` param is ignored!).
        let req = QueryRequest {
            operation: "customer".to_owned(),
            arguments: Some(json_struct(&json!({
                "id": 1,
                "X-Request-Tag": "trace-42"
            }))),
            ..QueryRequest::default()
        };
        let stream = conn
            .query(req, scope_in(Duration::from_secs(5)))
            .await
            .expect("query ok");
        let (chunks, complete) = collect_stream(stream).await.expect("collect ok");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].rows.len(), 1);
        assert!(!format!("{complete:?}").contains(canary));

        let recorded = fixture.recorded_requests();
        assert_eq!(recorded.len(), 1);
        if let Some((hdr_name, hdr_val)) = &expected_header {
            let matching: Vec<_> = recorded[0]
                .headers
                .iter()
                .filter(|(k, _)| k == hdr_name)
                .collect();
            assert_eq!(matching.len(), 1, "auth header must appear exactly once");
            assert_eq!(matching[0].1, *hdr_val);
        }
        if let Some(q_sub) = &expected_query {
            assert!(
                recorded[0].path_and_query.contains(q_sub),
                "expected query auth in {}",
                recorded[0].path_and_query
            );
        }

        // 2. Hostile 401/403/500 responses echoing the canary in body MUST NOT leak canary in NgcErrorInfo.
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            fixture.push_scripted_response(UpstreamResponse {
                status,
                headers,
                body: format!("rejected token {canary} at http://internal.secret/v1").into_bytes(),
            });
            let mut scope = scope_in(Duration::from_secs(5));
            scope
                .metadata
                .insert("authorization".to_owned(), format!("Bearer {canary}"));
            let stream = conn
                .query(
                    QueryRequest {
                        operation: "customer".to_owned(),
                        arguments: Some(json_struct(&json!({ "id": 1 }))),
                        ..QueryRequest::default()
                    },
                    scope,
                )
                .await
                .expect("stream starts");
            let err = collect_stream(stream)
                .await
                .expect_err("upstream error expected");
            assert!(
                !err.message().contains(canary),
                "leaked canary: {}",
                err.message()
            );
            assert!(
                !err.message().contains("internal.secret"),
                "leaked upstream URL/body: {}",
                err.message()
            );
        }
    }

    let logs = captured_logs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .join("\n");
    assert!(!logs.contains(canary), "logs leaked canary: {logs}");
}

// spec: CMP-030
#[tokio::test]
async fn recorded_requests_preserve_segments_encode_hostile_sku_and_reject_crlf_headers() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    for dot in ["..", "."] {
        fixture.clear_recorded();
        let err = conn
            .query(
                QueryRequest {
                    operation: "product".to_owned(),
                    arguments: Some(json_struct(&json!({ "sku": dot }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("dot segment must fail before sending");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
        assert!(err.message().contains("sku"));
        assert!(!err.message().contains(".."));
        assert_eq!(fixture.request_count(), 0);
    }

    // In `foreach`, `.` and `..` fail only their own index (`INVALID_ARGUMENT`).
    fixture.clear_recorded();
    let (fe_chunks, fe_complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "product".to_owned(),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: Some(json_struct(&json!({ "sku": ".." }))),
                    },
                    VariableSet {
                        index: 1,
                        values: Some(json_struct(&json!({ "sku": "." }))),
                    },
                    VariableSet {
                        index: 2,
                        values: Some(json_struct(&json!({ "sku": "widget-1" }))),
                    },
                ],
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("foreach starts"),
    )
    .await
    .expect("foreach completes");
    assert_eq!(fe_complete.upstream_calls, 1);
    assert_eq!(fixture.request_count(), 1);
    let by_idx: BTreeMap<u32, _> = fe_chunks.iter().map(|c| (c.foreach_index, c)).collect();
    for bad_idx in [0_u32, 1_u32] {
        let err_proto = by_idx[&bad_idx].error.as_ref().expect("per-index error");
        assert_eq!(
            err_proto.code,
            gap_proto::ngc::v1::ErrorCode::InvalidArgument as i32
        );
        assert!(by_idx[&bad_idx].rows.is_empty() && by_idx[&bad_idx].last_for_index);
    }
    assert_eq!(by_idx[&2].rows.len(), 1);
    assert!(by_idx[&2].error.is_none());

    for sku in ["a/b?admin=1#frag", "%2e%2e/secret"] {
        fixture.clear_recorded();
        let stream = conn
            .query(
                QueryRequest {
                    operation: "product".to_owned(),
                    arguments: Some(json_struct(&json!({ "sku": sku }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("query product");
        let (chunks, _) = collect_stream(stream).await.expect("collect product");
        assert_eq!(chunks[0].rows.len(), 1);
        let rec = &fixture.recorded_requests()[0];
        assert!(!rec.path_and_query.contains('?'));
        assert!(!rec.path_and_query.contains('#'));
        let segs: Vec<&str> = rec.path_and_query.split('/').skip(1).collect();
        assert_eq!(
            segs.len(),
            2,
            "must have exactly 2 segments: {}",
            rec.path_and_query
        );
        assert_eq!(segs[0], "products");
        assert_ne!(segs[1], ".");
        assert_ne!(segs[1], "..");
    }

    // CR/LF in header parameter is rejected BEFORE calling upstream.
    fixture.clear_recorded();
    let bad_hdr_err = conn
        .query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({
                    "id": 1,
                    "X-Request-Tag": "good\r\nX-Injected: evil"
                }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("CRLF header must fail synchronously");
    assert_eq!(bad_hdr_err.code, NgcErrorCode::InvalidArgument);
    assert_eq!(fixture.request_count(), 0);
}

// spec: NGC-060, NGC-061, NGC-023, CMP-033
#[tokio::test]
async fn error_mapping_table_covers_every_status_content_type_cap_redirect_and_keyed_404() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            max_upstream_body_bytes: 512,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // Unknown operation -> NOT_FOUND.
    let unknown = conn
        .query(
            QueryRequest {
                operation: "no_such_op".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("unknown op");
    assert_eq!(unknown.code, NgcErrorCode::NotFound);

    // Unadvertised predicate -> INVALID_ARGUMENT (NGC-023).
    let pred_err = conn
        .query(
            QueryRequest {
                operation: "customers".to_owned(),
                predicate: Some(Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "id".to_owned(),
                        op: 1,
                        value: None,
                    })),
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("predicate rejected");
    assert_eq!(pred_err.code, NgcErrorCode::InvalidArgument);

    // Keyed 404 (`GET /customers/999`) -> 0 rows, NOT an error.
    let keyed_404 = conn
        .query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 999 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("keyed 404 starts");
    let (chunks, complete) = collect_stream(keyed_404).await.expect("keyed 404 empty ok");
    assert_eq!(chunks.len(), 1);
    assert!(chunks[0].rows.is_empty());
    assert!(chunks[0].last_for_index);
    assert_eq!(complete.rows_total, 0);

    // Unkeyed 404 (`GET /customers`) -> UPSTREAM_ERROR (non-retryable).
    fixture.fail_next_with_status(StatusCode::NOT_FOUND, None, 1);
    let unkeyed_404 = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customers".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect_err("unkeyed 404 must fail");
    assert_eq!(unkeyed_404.code, NgcErrorCode::UpstreamError);
    assert!(!unkeyed_404.retryable);

    // Status table: 400, 422, 401, 403, 500, 502, 302 (redirect not followed).
    let cases = [
        (
            StatusCode::BAD_REQUEST,
            NgcErrorCode::InvalidArgument,
            false,
        ),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            NgcErrorCode::InvalidArgument,
            false,
        ),
        (StatusCode::UNAUTHORIZED, NgcErrorCode::UpstreamError, false),
        (StatusCode::FORBIDDEN, NgcErrorCode::UpstreamError, false),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            NgcErrorCode::UpstreamError,
            true,
        ),
        (StatusCode::BAD_GATEWAY, NgcErrorCode::UpstreamError, true),
        (StatusCode::FOUND, NgcErrorCode::UpstreamError, false),
    ];
    for (status, expected_code, expected_retryable) in cases {
        fixture.clear_recorded();
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if status.is_redirection() {
            headers.insert(
                LOCATION,
                HeaderValue::from_static("http://169.254.169.254/latest/meta-data"),
            );
        }
        fixture.push_scripted_response(UpstreamResponse {
            status,
            headers,
            body: br#"[{"id":1}]"#.to_vec(),
        });
        let err = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect_err("status must fail");
        assert_eq!(err.code, expected_code, "status {status}");
        assert_eq!(err.retryable, expected_retryable, "status {status}");
        assert_eq!(
            fixture.request_count(),
            1,
            "status {status} must not retry or follow redirect"
        );
    }

    // Over-cap upstream body -> UPSTREAM_ERROR.
    let mut hdrs = HeaderMap::new();
    hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    fixture.push_scripted_response(UpstreamResponse {
        status: StatusCode::OK,
        headers: hdrs,
        body: vec![b' '; 600],
    });
    let over_cap = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customers".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect_err("over-cap body must fail");
    assert_eq!(over_cap.code, NgcErrorCode::UpstreamError);

    // Non-JSON content-type -> UPSTREAM_ERROR when allow_binary == false, {"raw": base64} when true.
    let mut bin_hdrs = HeaderMap::new();
    bin_hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    fixture.push_scripted_response(UpstreamResponse {
        status: StatusCode::OK,
        headers: bin_hdrs.clone(),
        body: b"\x00\x01\x02gap".to_vec(),
    });
    let bad_ct = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customers".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect_err("binary rejected by default");
    assert_eq!(bad_ct.code, NgcErrorCode::UpstreamError);

    let bin_conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            allow_binary: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build allow_binary");
    fixture.push_scripted_response(UpstreamResponse {
        status: StatusCode::OK,
        headers: bin_hdrs,
        body: b"\x00\x01\x02gap".to_vec(),
    });
    let (bin_chunks, _) = collect_stream(
        bin_conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("starts"),
    )
    .await
    .expect("allow_binary succeeds");
    let row_json = Value::Object(prost_struct_to_json_map(&bin_chunks[0].rows[0]));
    assert_eq!(row_json, json!({ "raw": "AAECZ2Fw" }));
}

// spec: CMP-033, NGC-025, NGC-026
#[tokio::test(start_paused = true)]
async fn retry_table_honors_cap_retry_after_and_deadline_budget() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            max_retry_delay: Duration::from_secs(5),
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // 1. 429 with `Retry-After: 3` + 503 with HTTP-date (`1 s`) -> succeeds on 3rd attempt (`upstream_calls == 3`, elapsed == 4s).
    fixture.clear_recorded();
    fixture.fail_next_with_status(StatusCode::TOO_MANY_REQUESTS, Some("3"), 1);
    fixture.fail_next_with_status(
        StatusCode::SERVICE_UNAVAILABLE,
        Some("Wed, 21 Oct 2026 07:28:00 GMT"),
        1,
    );
    let t0 = Instant::now();
    let (chunks, complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(20)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect("retries succeed");
    assert_eq!(chunks[0].rows.len(), 1);
    assert_eq!(complete.upstream_calls, 3);
    assert_eq!(Instant::now().duration_since(t0), Duration::from_secs(4));

    // 2. Connect error is retried (up to 2 times) and counted in `upstream_calls`.
    fixture.clear_recorded();
    fixture.push_scripted_error(UpstreamError::Connect);
    let (_, complete_conn) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 2 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(20)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect("connect retry succeeds");
    assert_eq!(complete_conn.upstream_calls, 2);

    // 3. Retry cap is strictly 2 (3 total attempts): 3 consecutive 503s fail UNAVAILABLE even if 4th would succeed.
    fixture.clear_recorded();
    fixture.fail_next_with_status(StatusCode::SERVICE_UNAVAILABLE, Some("1"), 3);
    let cap_err = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(20)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect_err("must stop after 2 retries");
    assert_eq!(cap_err.code, NgcErrorCode::Unavailable);
    assert!(cap_err.retryable);
    assert_eq!(fixture.request_count(), 3);

    // 4. `Retry-After` exceeding remaining deadline fails IMMEDIATELY without sleeping!
    fixture.clear_recorded();
    fixture.fail_next_with_status(StatusCode::TOO_MANY_REQUESTS, Some("4"), 1);
    let t_before = Instant::now();
    let budget_err = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(2)),
        )
        .await
        .expect("starts"),
    )
    .await
    .expect_err("must fail immediately when Retry-After >= deadline");
    assert_eq!(budget_err.code, NgcErrorCode::Unavailable);
    assert!(budget_err.retryable);
    assert_eq!(budget_err.retry_after_ms, 4_000);
    assert_eq!(
        Instant::now(),
        t_before,
        "must not sleep when Retry-After exceeds deadline"
    );
    assert_eq!(fixture.request_count(), 1);
}

// spec: NGC-021, NGC-022, NGC-027
#[tokio::test]
async fn pagination_cursor_round_trip_tamper_rejections_and_size_truncation_drain() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            max_response_bytes: 8_192,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // Walk `customers` sorted descending by `credit_cents` in pages of 5 (`12` total -> `5 + 5 + 2`).
    let mut cursor = String::new();
    let mut collected_credits = Vec::new();
    let mut first_cursor = String::new();
    for page_idx in 0..3 {
        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    order_by: vec![OrderBy {
                        path: "credit_cents".to_owned(),
                        descending: true,
                    }],
                    page: Some(Page {
                        limit: 5,
                        cursor: cursor.clone(),
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("page starts"),
        )
        .await
        .expect("page ok");
        for row in &chunks[0].rows {
            let m = prost_struct_to_json_map(row);
            collected_credits.push(m["credit_cents"].as_f64().expect("num"));
        }
        if page_idx == 0 {
            first_cursor = complete.next_cursor.clone();
        }
        cursor = complete.next_cursor;
    }
    assert!(
        cursor.is_empty(),
        "3rd page of 12 must finish without trailing empty page"
    );
    assert_eq!(collected_credits.len(), FIXTURE_CUSTOMER_COUNT);
    for w in collected_credits.windows(2) {
        assert!(w[0] >= w[1], "not sorted descending: {collected_credits:?}");
    }

    // Cursor rejections: other arguments, other operation, other tenant, garbage.
    let wrong_args = conn
        .query(
            QueryRequest {
                operation: "customers".to_owned(),
                arguments: Some(json_struct(&json!({ "region": "eu" }))),
                order_by: vec![OrderBy {
                    path: "credit_cents".to_owned(),
                    descending: true,
                }],
                page: Some(Page {
                    limit: 5,
                    cursor: first_cursor.clone(),
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("cursor bound to arguments");
    assert_eq!(wrong_args.code, NgcErrorCode::InvalidArgument);

    let wrong_op = conn
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                page: Some(Page {
                    limit: 5,
                    cursor: first_cursor.clone(),
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("cursor bound to operation");
    assert_eq!(wrong_op.code, NgcErrorCode::InvalidArgument);

    let mut other_tenant_scope = scope_in(Duration::from_secs(5));
    other_tenant_scope.tenant_id = "tenant-beta".to_owned();
    let wrong_tenant = conn
        .query(
            QueryRequest {
                operation: "customers".to_owned(),
                order_by: vec![OrderBy {
                    path: "credit_cents".to_owned(),
                    descending: true,
                }],
                page: Some(Page {
                    limit: 5,
                    cursor: first_cursor,
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            other_tenant_scope,
        )
        .await
        .err()
        .expect("cursor bound to tenant");
    assert_eq!(wrong_tenant.code, NgcErrorCode::InvalidArgument);

    let garbage = conn
        .query(
            QueryRequest {
                operation: "customers".to_owned(),
                page: Some(Page {
                    limit: 5,
                    cursor: "not-a-valid-cursor".to_owned(),
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("garbage cursor");
    assert_eq!(garbage.code, NgcErrorCode::InvalidArgument);

    // Size truncation (`NGC-027`): drain `blobs` (40 x ~1 KiB) across 8 KiB caps; every row arrives once!
    let mut blob_ids = Vec::new();
    let mut blob_cursor = String::new();
    let mut saw_truncated = false;
    let mut drain_iters = 0_usize;
    loop {
        drain_iters += 1;
        assert!(
            drain_iters <= 50,
            "blob cursor drain must make forward progress"
        );
        let page = if blob_cursor.is_empty() {
            None
        } else {
            Some(Page {
                limit: 0,
                cursor: blob_cursor.clone(),
                offset: 0,
            })
        };
        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "blobs".to_owned(),
                    page,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("blobs query"),
        )
        .await
        .expect("blobs stream");
        if complete.truncated {
            saw_truncated = true;
        }
        for row in &chunks[0].rows {
            let m = prost_struct_to_json_map(row);
            #[allow(clippy::cast_possible_truncation)]
            blob_ids.push(m["id"].as_f64().expect("id") as i64);
        }
        if complete.next_cursor.is_empty() {
            break;
        }
        blob_cursor = complete.next_cursor;
    }
    assert!(
        saw_truncated,
        "40 KiB of blobs must truncate under 8 KiB cap"
    );
    let expected_ids: Vec<i64> = (1..=i64::try_from(FIXTURE_BLOB_COUNT).expect("i64")).collect();
    assert_eq!(blob_ids, expected_ids);
}

// spec: CMP-032, NGC-020, NGC-026, INV-18
#[tokio::test(start_paused = true)]
async fn native_and_emulated_foreach_batching_dedup_isolation_and_concurrency() {
    // 1. Native foreach with `max_batch_size = 3` (customized from shop doc) to verify `ceil(distinct / max_batch_size)`!
    let mut shop_val: Value = serde_json::from_slice(&shop_bytes()).expect("shop json");
    shop_val["paths"]["/customers/{id}"]["get"]["x-gap-in-param"]["max_batch_size"] = json!(3);
    let custom_doc = serde_json::to_vec(&shop_val).expect("serialize custom shop");

    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &custom_doc,
        OpenApiConfig {
            fanout_concurrency: 3,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // 7 distinct valid keys (1..=6 plus absent 999) + 1 duplicate (key 1 again) + 1 failing key ("bad") = 9 sets.
    // Note: `foreach` chunks ALL 8 distinct groups (`7` valid + `1` invalid `"bad"`) into batches of 3:
    // Batch 1: `[1, 2, 999]` (3 valid -> 1 upstream call),
    // Batch 2: `["bad", 3, 4]` (2 valid -> 1 upstream call),
    // Batch 3: `[5, 6]` (2 valid -> 1 upstream call) -> 3 upstream calls total, each with <= 3 ids!
    let sets = vec![
        VariableSet {
            index: 10,
            values: Some(json_struct(&json!({ "id": 1 }))),
        },
        VariableSet {
            index: 20,
            values: Some(json_struct(&json!({ "id": 2 }))),
        },
        VariableSet {
            index: 30,
            values: Some(json_struct(&json!({ "id": 999 }))),
        },
        VariableSet {
            index: 40,
            values: Some(json_struct(&json!({ "id": 1 }))),
        },
        VariableSet {
            index: 50,
            values: Some(json_struct(&json!({ "id": "bad" }))),
        },
        VariableSet {
            index: 60,
            values: Some(json_struct(&json!({ "id": 3 }))),
        },
        VariableSet {
            index: 70,
            values: Some(json_struct(&json!({ "id": 4 }))),
        },
        VariableSet {
            index: 80,
            values: Some(json_struct(&json!({ "id": 5 }))),
        },
        VariableSet {
            index: 90,
            values: Some(json_struct(&json!({ "id": 6 }))),
        },
    ];

    fixture.clear_recorded();
    let (chunks, complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                foreach: sets,
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(10)),
        )
        .await
        .expect("native foreach starts"),
    )
    .await
    .expect("native foreach completes");

    assert_eq!(
        complete.upstream_calls, 3,
        "expected 3 batched upstream calls"
    );
    assert_eq!(fixture.request_count(), 3);
    for rec in fixture.recorded_requests() {
        let ids_part = rec
            .path_and_query
            .split("ids=")
            .nth(1)
            .expect("ids query param");
        let ids_val = ids_part.split('&').next().expect("ids val");
        let count = ids_val.split(',').count();
        assert!(
            count <= 3,
            "batch exceeded max_batch_size=3: {}",
            rec.path_and_query
        );
    }

    // Absent key (index 30) closed empty without error; duplicate (10 and 40) both received id=1; failing (50) isolated.
    let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx.len(), 9);
    assert!(
        by_idx[&30].rows.is_empty() && by_idx[&30].last_for_index && by_idx[&30].error.is_none()
    );
    assert_eq!(by_idx[&10].rows, by_idx[&40].rows);
    assert_eq!(by_idx[&10].rows.len(), 1);
    assert!(by_idx[&50].error.is_some() && by_idx[&50].last_for_index);

    // 2. Emulated foreach (`order`, no `x-gap-in-param`): 6 distinct keys + 1 duplicate -> 6 upstream calls,
    //    and max concurrent requests never exceeds `fanout_concurrency = 3`.
    let emu_fixture = Arc::new(FixtureService::new());
    emu_fixture.set_handler_delay(Duration::from_millis(50));
    let emu_conn = OpenApiConnector::from_document_bytes(
        &custom_doc,
        OpenApiConfig {
            fanout_concurrency: 3,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&emu_fixture),
    )
    .expect("build emu");

    let order_sets = vec![
        VariableSet {
            index: 1,
            values: Some(json_struct(&json!({ "id": 1 }))),
        },
        VariableSet {
            index: 2,
            values: Some(json_struct(&json!({ "id": 2 }))),
        },
        VariableSet {
            index: 3,
            values: Some(json_struct(&json!({ "id": 3 }))),
        },
        VariableSet {
            index: 4,
            values: Some(json_struct(&json!({ "id": 4 }))),
        },
        VariableSet {
            index: 5,
            values: Some(json_struct(&json!({ "id": 5 }))),
        },
        VariableSet {
            index: 6,
            values: Some(json_struct(&json!({ "id": 999 }))),
        },
        VariableSet {
            index: 7,
            values: Some(json_struct(&json!({ "id": 1 }))),
        },
    ];
    let (emu_chunks, emu_complete) = collect_stream(
        emu_conn
            .query(
                QueryRequest {
                    operation: "order".to_owned(),
                    foreach: order_sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(10)),
            )
            .await
            .expect("emulated foreach starts"),
    )
    .await
    .expect("emulated foreach completes");

    assert_eq!(emu_complete.upstream_calls, 6);
    assert!(
        emu_fixture.max_concurrent_seen() <= 3,
        "concurrency {} exceeded fanout_concurrency=3",
        emu_fixture.max_concurrent_seen()
    );
    assert_eq!(emu_chunks.len(), 7);
}

// spec: NGC-025, NGC-071, NGC-072, NGC-090
#[tokio::test(start_paused = true)]
async fn deadlines_cancellation_and_health_capacity_weight_behave_deterministically() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            max_in_flight: 2,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // 1. Deadline already past -> upstream is NEVER called.
    let past_scope = CallScope::for_test(Instant::now() - Duration::from_millis(1));
    let past_err = conn
        .query(
            QueryRequest {
                operation: "slow".to_owned(),
                ..QueryRequest::default()
            },
            past_scope,
        )
        .await
        .err()
        .expect("past deadline fails immediately");
    assert_eq!(past_err.code, NgcErrorCode::DeadlineExceeded);
    assert_eq!(fixture.request_count(), 0);

    // 2. Mid-call deadline on `slow` -> drops upstream future (`active_in_flight() == 0`) and returns DEADLINE_EXCEEDED.
    let mut slow_stream = conn
        .query(
            QueryRequest {
                operation: "slow".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_millis(200)),
        )
        .await
        .expect("slow starts");
    let mid_err = slow_stream
        .next()
        .await
        .expect("item")
        .expect_err("deadline must fire");
    assert_eq!(mid_err.code, NgcErrorCode::DeadlineExceeded);
    drop(slow_stream);
    assert_eq!(fixture.active_in_flight(), 0);

    // 3. Cancellation & `max_in_flight` saturation (`max_in_flight = 2`):
    let cancel_scope_1 = scope_in(Duration::from_secs(30));
    let cancel_tok_1 = cancel_scope_1.cancel.clone();
    let mut s1 = conn
        .query(
            QueryRequest {
                operation: "slow".to_owned(),
                ..QueryRequest::default()
            },
            cancel_scope_1,
        )
        .await
        .expect("slot 1");

    // Drive `s1` once so `FixtureService::handle("/slow")` is actively running (`active_in_flight == 1`).
    tokio::select! {
        biased;
        _ = s1.next() => panic!("slow must not finish on its own"),
        () = tokio::time::sleep(Duration::from_millis(10)) => {}
    }
    assert_eq!(fixture.active_in_flight(), 1);

    let s2 = conn
        .query(
            QueryRequest {
                operation: "slow".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(30)),
        )
        .await
        .expect("slot 2");
    let saturated = conn
        .query(
            QueryRequest {
                operation: "slow".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(30)),
        )
        .await
        .err()
        .expect("slot 3 refused");
    assert_eq!(saturated.code, NgcErrorCode::ResourceExhausted);
    assert!(saturated.retryable);

    cancel_tok_1.cancel();
    let cancel_err = s1.next().await.expect("item").expect_err("cancelled");
    assert_eq!(cancel_err.code, NgcErrorCode::Cancelled);
    assert_eq!(
        fixture.active_in_flight(),
        0,
        "cancelling must drop the upstream request future immediately"
    );
    drop(s1);
    drop(s2);
    assert_eq!(fixture.active_in_flight(), 0);

    // 4. `Health` capacity_weight table: absent/garbage/out-of-range -> 1.0; valid ratio clamped to (0, 1].
    let weight_of = |resp: &HealthResponse| -> f64 {
        let details = resp.details.as_ref().expect("details present");
        let m = prost_struct_to_json_map(details);
        m["capacity_weight"].as_f64().expect("capacity_weight f64")
    };

    // Initial weight before any upstream response is 1.0.
    let h0 = conn
        .health(HealthRequest {}, scope_in(Duration::from_secs(1)))
        .await
        .expect("health 0");
    assert_eq!(h0.status, ServingStatus::Serving as i32);
    assert!((weight_of(&h0) - 1.0).abs() < 1e-9);

    let rate_cases: &[(Option<&str>, Option<&str>, f64, bool)] = &[
        (Some("100"), Some("25"), 0.25, true),
        (Some("100"), Some("0"), 0.0, false), // strictly > 0.0 and <= 0.05
        (Some("100"), Some("250"), 1.0, true), // clamped to <= 1.0
        (Some("100"), Some("garbage"), 1.0, true),
        (Some("0"), Some("10"), 1.0, true), // limit <= 0 invalid -> 1.0
        (Some("100"), Some("-5"), 1.0, true), // negative remaining invalid -> 1.0
        (None, None, 1.0, true),
    ];
    for &(lim, rem, expected, exact) in rate_cases {
        fixture.set_rate_limit_headers(lim, rem);
        let _ = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("query"),
        )
        .await
        .expect("collect");
        let h = conn
            .health(HealthRequest {}, scope_in(Duration::from_secs(1)))
            .await
            .expect("health");
        let w = weight_of(&h);
        assert!(w > 0.0 && w <= 1.0, "capacity_weight {w} out of (0, 1]");
        if exact {
            assert!(
                (w - expected).abs() < 1e-9,
                "for ({lim:?}, {rem:?}) expected {expected}, got {w}"
            );
        } else {
            assert!(
                w > 0.0 && w <= 0.05,
                "zero remaining should clamp to small positive floor, got {w}"
            );
        }
    }
}
