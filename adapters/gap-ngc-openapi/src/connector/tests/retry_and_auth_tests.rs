//! OpenAPI connector T2–T16 loopback, batching, auth collision, cursor, and retry boundary tests.

use super::*;

// spec: CMP-030, NGC-091
#[tokio::test]
#[ignore = "needs loopback sockets"]
async fn t2_loopback_socket_14_value_path_parameter_table() {
    let svc = Arc::new(FixtureService::new());
    let app = crate::fixture::router(Arc::clone(&svc));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let bytes = shop_bytes();
    let doc = OpenApiDocument::parse(&bytes).expect("parse");
    let ext = extract_operations(&doc).expect("extract");
    let bundle = build_schema_bundle(&doc, &ext).expect("bundle");
    let product = ext
        .operations
        .iter()
        .find(|o| o.name == "product")
        .expect("product");
    let schema = &bundle.operations["product"].input_json_schema;

    let conn = OpenApiConnector::new_http(
        &bytes,
        OpenApiConfig {
            base_url: format!("http://{addr}"),
            allow_insecure_upstream: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
    )
    .expect("build http connector");

    let probes_14 = [
        "widget-1", "..", ".", "a/b", "%2e%2e", "..%2f", "?x=1", "#frag", "\\", "a b", "é",
        "../admin", "%2E", "a\\..\\b",
    ];
    assert_eq!(probes_14.len(), 14);

    for sku in probes_14 {
        svc.clear_recorded();
        let args_map = json!({ "sku": sku }).as_object().cloned().expect("obj");
        if sku == "." || sku == ".." {
            assert!(build_request(product, schema, &args_map).is_err());
            let err = conn
                .query(
                    QueryRequest {
                        operation: "product".to_owned(),
                        arguments: Some(json_struct(&json!({ "sku": sku }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .err()
                .expect("dot segment refused before sending");
            assert_eq!(err.code, NgcErrorCode::InvalidArgument);
            assert_eq!(
                svc.request_count(),
                0,
                "no request must be sent for {sku:?}"
            );
        } else {
            let built = build_request(product, schema, &args_map).expect("builder accepts");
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
                .expect("query starts");
            let (chunks, _) = collect_stream(stream).await.expect("query succeeds");
            assert_eq!(chunks[0].rows.len(), 1, "sku={sku:?}");
            assert_eq!(svc.request_count(), 1, "sku={sku:?}");
            let rec = &svc.recorded_requests()[0];
            assert_eq!(
                rec.path_and_query, built.path_and_query,
                "server-received path must match built path for sku={sku:?}"
            );
        }
    }

    server.abort();
}

// spec: NGC-020, CMP-032
#[tokio::test]
async fn t4_native_foreach_rejects_unsupported_per_index_variable_and_never_sends_failed_key() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    let canary_tag = "tag_secret_value_01";
    let sets = vec![
        VariableSet {
            index: 0,
            values: Some(json_struct(&json!({
                "id": 1,
                "X_Request_Tag": canary_tag
            }))),
        },
        VariableSet {
            index: 1,
            values: Some(json_struct(&json!({ "id": 2 }))),
        },
    ];

    let (chunks, complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                foreach: sets,
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("foreach starts"),
    )
    .await
    .expect("foreach completes");

    assert_eq!(complete.upstream_calls, 1);
    assert_eq!(fixture.request_count(), 1);

    let recorded = fixture.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert!(
        !recorded[0].path_and_query.contains("ids=1"),
        "failed index key must not be sent upstream: {}",
        recorded[0].path_and_query
    );
    assert!(
        recorded[0].path_and_query.contains("ids=2"),
        "valid index key must be sent: {}",
        recorded[0].path_and_query
    );

    let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx.len(), 2);

    let err0 = by_idx[&0].error.as_ref().expect("index 0 must fail");
    assert_eq!(
        err0.code,
        gap_proto::ngc::v1::ErrorCode::InvalidArgument as i32
    );
    assert_eq!(
        err0.message,
        "variable `X_Request_Tag` is not supported by the batch endpoint of `customer`"
    );
    assert!(!err0.message.contains(canary_tag));
    assert!(by_idx[&0].rows.is_empty() && by_idx[&0].last_for_index);

    assert!(by_idx[&1].error.is_none());
    assert_eq!(by_idx[&1].rows.len(), 1);
    let row1 = prost_struct_to_json_map(&by_idx[&1].rows[0]);
    assert_eq!(json_number_as_exact_i64(&row1["id"]), Some(2));
}

// spec: NGC-020, CMP-032
#[tokio::test]
async fn t5_native_foreach_groups_shared_variables_deterministically_and_matches_solo_reads() {
    #[derive(Default)]
    struct BatchVarsUpstream {
        recorded: std::sync::Mutex<Vec<String>>,
    }

    impl BatchVarsUpstream {
        fn project_item(id: i64, fields: Option<&str>) -> Option<Value> {
            if !(1..=4).contains(&id) {
                return None;
            }
            match fields {
                Some("detail") => Some(json!({
                    "id": id,
                    "name": format!("Item {id}"),
                    "sku": format!("SKU-{id:02}"),
                    "stock": id * 10
                })),
                _ => Some(json!({
                    "id": id,
                    "name": format!("Item {id}")
                })),
            }
        }
    }

    impl Upstream for Arc<BatchVarsUpstream> {
        async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            self.recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(req.path_and_query.clone());

            let (path, query_opt) = match req.path_and_query.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (req.path_and_query.as_str(), None),
            };
            let mut fields: Option<String> = None;
            let mut ids: Vec<i64> = Vec::new();
            if let Some(q) = query_opt {
                for pair in q.split('&').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "fields" {
                            fields = Some(v.to_owned());
                        } else if k == "ids" {
                            for raw_id in v.split(',').filter(|s| !s.is_empty()) {
                                if let Ok(parsed) = raw_id.parse::<i64>() {
                                    ids.push(parsed);
                                }
                            }
                        }
                    }
                }
            }

            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );

            if path == "/items" {
                let rows: Vec<Value> = ids
                    .into_iter()
                    .filter_map(|id| BatchVarsUpstream::project_item(id, fields.as_deref()))
                    .collect();
                return Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&rows).expect("json"),
                });
            }
            if let Some(id_str) = path.strip_prefix("/items/")
                && let Ok(id) = id_str.parse::<i64>()
            {
                if let Some(obj) = BatchVarsUpstream::project_item(id, fields.as_deref()) {
                    return Ok(UpstreamResponse {
                        status: StatusCode::OK,
                        headers,
                        body: serde_json::to_vec(&obj).expect("json"),
                    });
                }
                return Ok(UpstreamResponse {
                    status: StatusCode::NOT_FOUND,
                    headers,
                    body: b"{\"error\":\"not found\"}".to_vec(),
                });
            }
            Ok(UpstreamResponse {
                status: StatusCode::NOT_FOUND,
                headers,
                body: b"{}".to_vec(),
            })
        }
    }

    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/openapi/batch_vars.openapi.json");
    let doc_bytes = std::fs::read(fixture_path).expect("read batch_vars.openapi.json");
    let upstream = Arc::new(BatchVarsUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc_bytes,
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build connector");

    let cases = [
        (0_u32, 1_i64, "summary"),
        (1_u32, 2_i64, "detail"),
        (2_u32, 3_i64, "summary"),
        (3_u32, 4_i64, "detail"),
    ];
    let sets: Vec<VariableSet> = cases
        .iter()
        .map(|(idx, id, fields)| VariableSet {
            index: *idx,
            values: Some(json_struct(&json!({ "id": *id, "fields": *fields }))),
        })
        .collect();

    let (chunks, complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "item".to_owned(),
                foreach: sets,
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("foreach starts"),
    )
    .await
    .expect("foreach completes");

    assert_eq!(complete.upstream_calls, 2);
    let batch_recorded = upstream
        .recorded
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(
        batch_recorded,
        vec![
            "/items?fields=detail&ids=2,4".to_owned(),
            "/items?fields=summary&ids=1,3".to_owned(),
        ]
    );

    let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx.len(), 4);

    for (idx, id, fields) in cases {
        let (solo_chunks, _) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "item".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": id, "fields": fields }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("solo starts"),
        )
        .await
        .expect("solo completes");
        assert_eq!(
            by_idx[&idx].rows, solo_chunks[0].rows,
            "foreach index {idx} must equal solo read for id={id} fields={fields}"
        );
    }
}

// spec: CMP-032, NGC-015, NGC-020, NGC-026
#[tokio::test]
async fn t6_native_batch_with_server_paging_caps_max_batch_size_and_sends_explicit_limit() {
    #[derive(Default)]
    struct DefaultPageSizeOneUpstream {
        recorded: std::sync::Mutex<Vec<String>>,
    }

    impl Upstream for Arc<DefaultPageSizeOneUpstream> {
        async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            self.recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(req.path_and_query.clone());

            let query_opt = req.path_and_query.split_once('?').map(|(_, q)| q);
            let mut wanted_ids: Vec<i64> = Vec::new();
            // Simulate a server that applies a tiny default page size (`1`) whenever `limit` is omitted.
            let mut effective_limit: usize = 1;
            if let Some(q) = query_opt {
                for pair in q.split('&').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "ids" {
                            for part in v.split(',').filter(|s| !s.is_empty()) {
                                if let Ok(parsed) = part.parse::<i64>() {
                                    wanted_ids.push(parsed);
                                }
                            }
                        } else if k == "limit"
                            && let Ok(lim) = v.parse::<usize>()
                        {
                            effective_limit = lim;
                        }
                    }
                }
            }

            let rows: Vec<Value> = wanted_ids
                .into_iter()
                .take(effective_limit)
                .map(|id| {
                    json!({
                        "id": id,
                        "name": format!("Customer {id}"),
                        "region": "eu",
                        "credit_cents": id * 100
                    })
                })
                .collect();

            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&rows).expect("json"),
            })
        }
    }

    let mut shop_json: Value = serde_json::from_slice(&shop_bytes()).expect("parse shop");
    // Set `/customers` `limit.maximum = 5` while `/customers/{id}` keeps `x-gap-in-param.max_batch_size = 50`.
    let params = shop_json["paths"]["/customers"]["get"]["parameters"]
        .as_array_mut()
        .expect("customers parameters");
    let limit_param = params
        .iter_mut()
        .find(|p| p["name"] == "limit")
        .expect("limit param");
    limit_param["schema"]["maximum"] = json!(5);
    assert_eq!(
        shop_json["paths"]["/customers/{id}"]["get"]["x-gap-in-param"]["max_batch_size"],
        json!(50)
    );
    let doc_bytes = serde_json::to_vec(&shop_json).expect("serialize");

    let upstream = Arc::new(DefaultPageSizeOneUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc_bytes,
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build connector");

    let desc = conn
        .describe(DescribeRequest::default(), scope_in(Duration::from_secs(5)))
        .await
        .expect("describe")
        .description
        .expect("description");
    assert_eq!(
        desc.limits.expect("limits").max_batch_size,
        5,
        "Describe.limits.max_batch_size must reflect target limit.maximum cap"
    );

    let sets: Vec<VariableSet> = (1_i64..=12_i64)
        .enumerate()
        .map(|(idx, id)| VariableSet {
            index: u32::try_from(idx).expect("u32"),
            values: Some(json_struct(&json!({ "id": id }))),
        })
        .collect();

    let (chunks, complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                foreach: sets,
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("foreach starts"),
    )
    .await
    .expect("foreach completes");

    assert_eq!(complete.upstream_calls, 3);
    let recorded = upstream
        .recorded
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(recorded.len(), 3);

    for rec in &recorded {
        let query = rec.split_once('?').map(|(_, q)| q).expect("query string");
        let mut key_count: Option<usize> = None;
        let mut sent_limit: Option<usize> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "ids" {
                    key_count = Some(v.split(',').filter(|s| !s.is_empty()).count());
                } else if k == "limit" {
                    sent_limit = Some(v.parse::<usize>().expect("limit usize"));
                }
            }
        }
        let kc = key_count.expect("ids present");
        assert!(kc <= 5, "chunk exceeded cap 5: {rec}");
        let sl = sent_limit.expect("limit present");
        assert!(
            sl <= 5,
            "native batch limit must never exceed declared limit.maximum=5: {rec}"
        );
        assert!(
            sl >= kc,
            "every batch call must send limit >= its key count: {rec}"
        );
    }

    // All 12 distinct keys received their row despite server's default page size of 1.
    let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx.len(), 12);
    for idx in 0_u32..12_u32 {
        assert!(by_idx[&idx].error.is_none());
        assert_eq!(
            by_idx[&idx].rows.len(),
            1,
            "index {idx} was silently dropped"
        );
        let row = prost_struct_to_json_map(&by_idx[&idx].rows[0]);
        assert_eq!(
            json_number_as_exact_i64(&row["id"]),
            Some(i64::from(idx) + 1)
        );
    }
}

// spec: CMP-031, INV-15
#[tokio::test]
async fn t11_auth_parameter_collision_retains_only_connector_header_and_skips_query_operation() {
    // 1. Header collision (`A05`): operation declares `X-Api-Key`, caller passes spoofed value,
    //    upstream receives ONLY the connector's credential header (count == 1).
    let hdr_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "HdrCollision", "version": "1.0.0" },
        "paths": {
            "/customers/{id}": {
                "get": {
                    "operationId": "customer",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "integer", "minimum": 1 } },
                        { "name": "X-Api-Key", "in": "header", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": { "type": "object", "properties": { "id": { "type": "integer" } } }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    let hdr_fixture = Arc::new(FixtureService::new());
    let mut creds = StaticCredentialSource::new();
    creds.insert("hdr_secret", "CONNECTOR_REAL_HEADER_CRED");
    creds.insert("qry_secret", "CONNECTOR_REAL_QUERY_CRED");

    let hdr_conn = OpenApiConnector::from_document_bytes(
        &serde_json::to_vec(&hdr_doc).expect("json"),
        OpenApiConfig {
            auth: AuthConfig::ApiKey {
                location: ApiKeyLocation::Header,
                name: "x-api-key".to_owned(),
                credential: "hdr_secret".to_owned(),
            },
            ..OpenApiConfig::default()
        },
        &creds,
        Arc::clone(&hdr_fixture),
    )
    .expect("build hdr_conn");

    let _ = collect_stream(
        hdr_conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({
                        "id": 1,
                        "X_Api_Key": "CALLER_SPOOFED_HEADER_CRED"
                    }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("query starts"),
    )
    .await
    .expect("query completes");

    let hdr_recorded = hdr_fixture.recorded_requests();
    assert_eq!(hdr_recorded.len(), 1);
    let matching_headers: Vec<&(String, String)> = hdr_recorded[0]
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-api-key"))
        .collect();
    assert_eq!(
        matching_headers.len(),
        1,
        "exactly one x-api-key header must reach upstream: {:?}",
        hdr_recorded[0].headers
    );
    assert_eq!(matching_headers[0].1, "CONNECTOR_REAL_HEADER_CRED");

    // 2. Query collision (`R-4`): operation declaring query param colliding case-insensitively
    //    with configured ApiKey query name is skipped with `auth_parameter_collision`.
    let qry_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "QryCollision", "version": "1.0.0" },
        "paths": {
            "/colliding": {
                "get": {
                    "operationId": "colliding",
                    "parameters": [
                        { "name": "API_KEY", "in": "query", "required": false, "schema": { "type": "string" } }
                    ],
                    "responses": { "200": { "description": "ok" } }
                }
            },
            "/customers/{id}": {
                "get": {
                    "operationId": "customer",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "integer", "minimum": 1 } }
                    ],
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    });
    let qry_fixture = Arc::new(FixtureService::new());
    let qry_conn = OpenApiConnector::from_document_bytes(
        &serde_json::to_vec(&qry_doc).expect("json"),
        OpenApiConfig {
            auth: AuthConfig::ApiKey {
                location: ApiKeyLocation::Query,
                name: "api_key".to_owned(),
                credential: "qry_secret".to_owned(),
            },
            ..OpenApiConfig::default()
        },
        &creds,
        Arc::clone(&qry_fixture),
    )
    .expect("build qry_conn");

    let report = qry_conn.extraction_report();
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].path, "/colliding");
    assert_eq!(report.skipped[0].operation_id.as_deref(), Some("colliding"));
    assert_eq!(report.skipped[0].reason, "auth_parameter_collision");

    let op_names: Vec<&str> = qry_conn
        .description()
        .operations
        .iter()
        .map(|o| o.name.as_str())
        .collect();
    assert_eq!(op_names, vec!["customer"]);

    let skipped_call = qry_conn
        .query(
            QueryRequest {
                operation: "colliding".to_owned(),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("colliding op must not be callable");
    assert_eq!(skipped_call.code, NgcErrorCode::NotFound);
    assert_eq!(qry_fixture.request_count(), 0);

    let _ = collect_stream(
        qry_conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("customer starts"),
    )
    .await
    .expect("customer completes");
    assert_eq!(
        qry_fixture.recorded_requests()[0].path_and_query,
        "/customers/1?api_key=CONNECTOR_REAL_QUERY_CRED"
    );
}

// spec: CMP-031, INV-15
#[test]
fn t12_basic_auth_invalid_user_rejected_at_connector_build_without_leaking_secret() {
    let canary = "TOP_SECRET_BASIC_PASSWORD_777";
    let mut creds = StaticCredentialSource::new();
    creds.insert("basic_pw", canary);
    let bytes = shop_bytes();

    for bad_user in [
        "",
        "alice:admin",
        "alice\n",
        "alice\r",
        "alice\t",
        "alice\0",
        "alice\x1f",
        "alice\x7f",
    ] {
        let err = OpenApiConnector::from_document_bytes(
            &bytes,
            OpenApiConfig {
                auth: AuthConfig::Basic {
                    user: bad_user.to_owned(),
                    credential: "basic_pw".to_owned(),
                },
                ..OpenApiConfig::default()
            },
            &creds,
            Arc::new(FixtureService::new()),
        )
        .expect_err("invalid Basic user must be refused at connector build");

        assert!(
            matches!(
                err,
                ConnectorBuildError::Auth(AuthError::InvalidAuthParameter(_))
            ),
            "unexpected error for {bad_user:?}: {err:?}"
        );
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains(canary),
            "display leaked secret: {display}"
        );
        assert!(!debug.contains(canary), "debug leaked secret: {debug}");
    }

    // Exact `< 0x20` boundary: `0x20` (ASCII space) is not a control character and is accepted.
    assert!(
        OpenApiConnector::from_document_bytes(
            &bytes,
            OpenApiConfig {
                auth: AuthConfig::Basic {
                    user: "alice ".to_owned(),
                    credential: "basic_pw".to_owned(),
                },
                ..OpenApiConfig::default()
            },
            &creds,
            Arc::new(FixtureService::new()),
        )
        .is_ok()
    );
}

// spec: NGC-021, CMP-032
#[tokio::test]
async fn t13_cursor_bound_to_version_and_operation_under_identical_args_hash() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // Issue a cursor from `customers` with empty arguments `{}` and empty `order_by` `[]`.
    let (_, complete) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customers".to_owned(),
                page: Some(Page {
                    cursor: String::new(),
                    limit: 2,
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .expect("page 1 starts"),
    )
    .await
    .expect("page 1 completes");
    assert!(!complete.next_cursor.is_empty());

    // 1. Replay the `customers` cursor on `orders` with identical `{}` args and `[]` `order_by`
    //    (so `args_hash` and `tenant_id` are identical — ONLY `token.op` differs, `C03`).
    fixture.clear_recorded();
    let cross_op_err = conn
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                page: Some(Page {
                    cursor: complete.next_cursor.clone(),
                    limit: 2,
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("cursor replayed on another operation must fail");
    assert_eq!(cross_op_err.code, NgcErrorCode::InvalidArgument);
    assert_eq!(fixture.request_count(), 0);

    // 2. Unsigned hex-encoded JSON cursor AND MAC-signed cursors with `v != 1` are rejected (`NGC-022`).
    let empty_args_hash = canonical_args_and_order_hash(&Map::new(), &[]);
    let unsigned = encode_hex(
        &serde_json::to_vec(&CursorToken {
            v: 1,
            op: "customers".to_owned(),
            args_hash: empty_args_hash.clone(),
            tenant: "tenant-alpha".to_owned(),
            offset: 2,
        })
        .expect("json"),
    );
    let unsigned_err = conn
        .query(
            QueryRequest {
                operation: "customers".to_owned(),
                page: Some(Page {
                    cursor: unsigned,
                    limit: 2,
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(5)),
        )
        .await
        .err()
        .expect("unsigned cursor must fail");
    assert_eq!(unsigned_err.code, NgcErrorCode::InvalidArgument);
    assert_eq!(fixture.request_count(), 0);

    for bad_v in [0_u8, 2_u8] {
        let payload = serde_json::to_vec(&CursorToken {
            v: bad_v,
            op: "customers".to_owned(),
            args_hash: empty_args_hash.clone(),
            tenant: "tenant-alpha".to_owned(),
            offset: 2,
        })
        .expect("json");
        let mac = compute_cursor_mac(conn.cursor_key(), &payload);
        let forged = format!("{}.{}", encode_hex(&payload), encode_hex(&mac));
        fixture.clear_recorded();
        let v_err = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: forged,
                        limit: 2,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("wrong cursor version must fail");
        assert_eq!(v_err.code, NgcErrorCode::InvalidArgument, "v={bad_v}");
        assert_eq!(fixture.request_count(), 0);
    }
}

// spec: NGC-060, NGC-061, CMP-033, INV-15
#[tokio::test]
async fn t14_upstream_401_and_403_return_fixed_upstream_error_message_without_leak() {
    let cred_canary = "SUPER_SECRET_BEARER_401_403";
    let body_canary = "UPSTREAM_AUTH_BODY_CANARY_999";
    let mut creds = StaticCredentialSource::new();
    creds.insert("tok", cred_canary);

    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            auth: AuthConfig::Bearer {
                credential: "tok".to_owned(),
            },
            ..OpenApiConfig::default()
        },
        &creds,
        Arc::clone(&fixture),
    )
    .expect("build");

    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        fixture.clear_recorded();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        fixture.push_scripted_response(UpstreamResponse {
            status,
            headers,
            body: format!(r#"{{"detail":"{body_canary} token={cred_canary}"}}"#).into_bytes(),
        });

        let stream = conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("stream starts");
        let err = collect_stream(stream)
            .await
            .expect_err("401/403 must fail UPSTREAM_ERROR");

        assert_eq!(err.code, NgcErrorCode::UpstreamError, "status={status}");
        assert!(!err.retryable, "status={status}");
        assert_eq!(
            err.message(),
            "upstream rejected connector credentials",
            "status={status}"
        );
        assert!(!err.message().contains(cred_canary));
        assert!(!err.message().contains(body_canary));
        assert_eq!(fixture.request_count(), 1, "401/403 must not retry");
    }
}

// spec: NGC-060, NGC-061, NGC-025, CMP-033
#[tokio::test(start_paused = true)]
async fn t15_retry_boundaries_no_extra_sleep_after_last_retry_and_exact_deadline_cutoff() {
    let fixture = Arc::new(FixtureService::new());
    let conn = OpenApiConnector::from_document_bytes(
        &shop_bytes(),
        OpenApiConfig {
            max_retry_delay: Duration::from_secs(2),
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&fixture),
    )
    .expect("build");

    // 1. `C07` (429 / 503): after the 2nd retry (attempt 2, 3rd total request) fails,
    //    return UNAVAILABLE with capped `retry_after_ms` and NO extra sleep (`2 * 2000ms = 4000ms`).
    for status in [
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        fixture.clear_recorded();
        fixture.fail_next_with_status(status, Some("10"), 3);
        let t0 = Instant::now();
        let stream = conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(30)),
            )
            .await
            .expect("stream starts");
        let err = collect_stream(stream)
            .await
            .expect_err("exhausted retries must fail");
        assert_eq!(err.code, NgcErrorCode::Unavailable, "status={status}");
        assert!(err.retryable);
        assert_eq!(err.retry_after_ms, 2000, "status={status}");
        assert_eq!(fixture.request_count(), 3, "status={status}");
        assert_eq!(
            t0.elapsed(),
            Duration::from_millis(4000),
            "must sleep only between attempts 0->1 and 1->2, never after attempt 2 ({status})"
        );
    }

    // Same `C07` check on `UpstreamError::Connect` (`DEFAULT_BACKOFF_DELAY = 50ms` -> `2 * 50ms = 100ms`).
    fixture.clear_recorded();
    for _ in 0..3 {
        fixture.push_scripted_error(UpstreamError::Connect);
    }
    let t_conn = Instant::now();
    let conn_err = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_secs(30)),
        )
        .await
        .expect("stream starts"),
    )
    .await
    .expect_err("connect retries exhausted");
    assert_eq!(conn_err.code, NgcErrorCode::Unavailable);
    assert_eq!(conn_err.retry_after_ms, 50);
    assert_eq!(fixture.request_count(), 3);
    assert_eq!(t_conn.elapsed(), Duration::from_millis(100));

    // 2. `C08` (429/503): delay ending EXACTLY at deadline (`1000ms == 1000ms`) fails immediately
    //    without sleeping (`elapsed == 0`), whereas 1 ms more budget (`1001ms`) sleeps `1000ms` and retries.
    fixture.clear_recorded();
    fixture.fail_next_with_status(StatusCode::SERVICE_UNAVAILABLE, Some("1"), 1);
    let t_exact = Instant::now();
    let exact_err = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_millis(1000)),
        )
        .await
        .expect("stream starts"),
    )
    .await
    .expect_err("delay == remaining deadline must fail at once");
    assert_eq!(exact_err.code, NgcErrorCode::Unavailable);
    assert_eq!(exact_err.retry_after_ms, 1000);
    assert_eq!(fixture.request_count(), 1);
    assert_eq!(t_exact.elapsed(), Duration::ZERO);

    fixture.clear_recorded();
    fixture.fail_next_with_status(StatusCode::SERVICE_UNAVAILABLE, Some("1"), 1);
    let t_minus_1ms = Instant::now();
    let (ok_chunks, _) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_millis(1001)),
        )
        .await
        .expect("stream starts"),
    )
    .await
    .expect("1ms before deadline must sleep and succeed on retry");
    assert_eq!(ok_chunks[0].rows.len(), 1);
    assert_eq!(fixture.request_count(), 2);
    assert_eq!(t_minus_1ms.elapsed(), Duration::from_millis(1000));

    // Same `C08` exact boundary on `UpstreamError::Connect` (`delay = 50ms` vs `50ms` / `51ms`).
    fixture.clear_recorded();
    fixture.push_scripted_error(UpstreamError::Connect);
    let t_c_exact = Instant::now();
    let c_exact_err = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_millis(50)),
        )
        .await
        .expect("stream starts"),
    )
    .await
    .expect_err("connect delay == deadline must fail at once");
    assert_eq!(c_exact_err.code, NgcErrorCode::Unavailable);
    assert_eq!(c_exact_err.retry_after_ms, 50);
    assert_eq!(fixture.request_count(), 1);
    assert_eq!(t_c_exact.elapsed(), Duration::ZERO);

    fixture.clear_recorded();
    fixture.push_scripted_error(UpstreamError::Connect);
    let t_c_ok = Instant::now();
    let (c_ok_chunks, _) = collect_stream(
        conn.query(
            QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({ "id": 1 }))),
                ..QueryRequest::default()
            },
            scope_in(Duration::from_millis(51)),
        )
        .await
        .expect("stream starts"),
    )
    .await
    .expect("connect 1ms before deadline must retry and succeed");
    assert_eq!(c_ok_chunks[0].rows.len(), 1);
    assert_eq!(fixture.request_count(), 2);
    assert_eq!(t_c_ok.elapsed(), Duration::from_millis(50));
}

// spec: NGC-021, NGC-027, CMP-032
#[tokio::test]
async fn t16_exact_max_response_bytes_and_last_page_lookahead_boundaries() {
    let bytes = shop_bytes();
    let probe_fixture = Arc::new(FixtureService::new());
    let probe_conn = OpenApiConnector::from_document_bytes(
        &bytes,
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Arc::clone(&probe_fixture),
    )
    .expect("build probe");

    // Measure the exact encoded wire byte size of the last 2 blob rows (`offset = 38`, `limit = 2`).
    let last_two_offset = u32::try_from(FIXTURE_BLOB_COUNT - 2).expect("u32");
    let (probe_chunks, probe_complete) = collect_stream(
        probe_conn
            .query(
                QueryRequest {
                    operation: "blobs".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 2,
                        offset: last_two_offset,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("probe starts"),
    )
    .await
    .expect("probe completes");
    assert_eq!(probe_chunks[0].rows.len(), 2);
    assert!(!probe_complete.truncated);
    assert!(probe_complete.next_cursor.is_empty());

    let exact_cap: u64 = probe_chunks[0]
        .rows
        .iter()
        .map(gap_ngc_sdk::foreach::encoded_row_bytes)
        .sum();

    // 1. `C10`: rows whose encoded byte total equals `max_response_bytes` are NOT truncated.
    let exact_conn = OpenApiConnector::from_document_bytes(
        &bytes,
        OpenApiConfig {
            max_response_bytes: exact_cap,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::new(FixtureService::new()),
    )
    .expect("build exact_conn");
    let (exact_chunks, exact_complete) = collect_stream(
        exact_conn
            .query(
                QueryRequest {
                    operation: "blobs".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 2,
                        offset: last_two_offset,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("exact starts"),
    )
    .await
    .expect("exact completes");
    assert_eq!(exact_chunks[0].rows.len(), 2);
    assert!(!exact_complete.truncated);
    assert!(exact_complete.next_cursor.is_empty());

    // One byte less (`exact_cap - 1`) cuts the second row, sets `truncated = true`, and emits `next_cursor`.
    let minus_one_conn = OpenApiConnector::from_document_bytes(
        &bytes,
        OpenApiConfig {
            max_response_bytes: exact_cap - 1,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::new(FixtureService::new()),
    )
    .expect("build minus_one_conn");
    let (cut_chunks, cut_complete) = collect_stream(
        minus_one_conn
            .query(
                QueryRequest {
                    operation: "blobs".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 2,
                        offset: last_two_offset,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("cut starts"),
    )
    .await
    .expect("cut completes");
    assert_eq!(cut_chunks[0].rows.len(), 1);
    assert!(cut_complete.truncated);
    assert!(!cut_complete.next_cursor.is_empty());

    // 2. `C11`: a last page holding EXACTLY `limit` rows (`limit = 4`, `offset = 8` on 12 customers:
    //    upstream is asked for `limit + 1 = 5` and returns `4`) emits 4 rows and `next_cursor = ""`.
    probe_fixture.clear_recorded();
    let exact_last_offset = u32::try_from(FIXTURE_CUSTOMER_COUNT - 4).expect("u32");
    let (last_chunks, last_complete) = collect_stream(
        probe_conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 4,
                        offset: exact_last_offset,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("last page starts"),
    )
    .await
    .expect("last page completes");
    assert_eq!(
        probe_fixture.recorded_requests()[0].path_and_query,
        format!("/customers?limit=5&offset={exact_last_offset}")
    );
    assert_eq!(last_chunks[0].rows.len(), 4);
    assert!(!last_complete.truncated);
    assert!(
        last_complete.next_cursor.is_empty(),
        "exact last page must have empty next_cursor"
    );

    // One row earlier (`offset = 7`, `limit = 4`: upstream gets `limit=5` and returns 5 rows)
    // emits 4 rows and a non-empty `next_cursor`.
    probe_fixture.clear_recorded();
    let more_offset = exact_last_offset - 1;
    let (more_chunks, more_complete) = collect_stream(
        probe_conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 4,
                        offset: more_offset,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("more page starts"),
    )
    .await
    .expect("more page completes");
    assert_eq!(
        probe_fixture.recorded_requests()[0].path_and_query,
        format!("/customers?limit=5&offset={more_offset}")
    );
    assert_eq!(more_chunks[0].rows.len(), 4);
    assert!(!more_complete.next_cursor.is_empty());

    // 3. `page.limit = 0` sends no `limit=` query parameter, and `page.limit` above a tighter
    //    configured `max_page_size = 50` is clamped (`500` -> `limit=51&offset=0`).
    probe_fixture.clear_recorded();
    let _ = collect_stream(
        probe_conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 0,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("zero limit starts"),
    )
    .await
    .expect("zero limit completes");
    assert_eq!(
        probe_fixture.recorded_requests()[0].path_and_query,
        "/customers"
    );

    let clamp_fixture = Arc::new(FixtureService::new());
    let clamp_conn = OpenApiConnector::from_document_bytes(
        &bytes,
        OpenApiConfig {
            max_page_size: 50,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&clamp_fixture),
    )
    .expect("build clamp_conn");
    let _ = collect_stream(
        clamp_conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 500,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("clamped limit starts"),
    )
    .await
    .expect("clamped limit completes");
    assert_eq!(
        clamp_fixture.recorded_requests()[0].path_and_query,
        "/customers?limit=51&offset=0"
    );
}
