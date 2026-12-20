//! OpenAPI connector mutation idempotency, non-finite floats, and multi-row native foreach tests.

use super::*;

// spec: INV-09
#[tokio::test]
async fn mutate_idempotency_cache_is_isolated_per_tenant() {
    #[derive(Default)]
    struct MutateUpstream {
        calls: AtomicU64,
    }

    impl Upstream for Arc<MutateUpstream> {
        async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            Err(UpstreamError::Transport)
        }

        async fn send_with_method(
            &self,
            _method: &str,
            _req: UpstreamRequest,
            body: Option<Vec<u8>>,
        ) -> Result<UpstreamResponse, UpstreamError> {
            let seq = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
            let req_json: Value = body
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok())
                .unwrap_or_else(|| json!({}));
            let sku = req_json.get("sku").and_then(Value::as_str).unwrap_or("");
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            let resp_bytes = serde_json::to_vec(&json!({
                "id": format!("order-{seq}"),
                "sku": sku,
            }))
            .expect("serialize response");
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: resp_bytes,
            })
        }
    }

    let doc = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "OrdersApi", "version": "1.0.0" },
        "paths": {
            "/orders": {
                "post": {
                    "operationId": "createOrder",
                    "x-gap-side-effect": "REVERSIBLE",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["sku"],
                                    "properties": {
                                        "sku": { "type": "string" }
                                    }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": { "type": "string" },
                                            "sku": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }))
    .expect("serialize openapi doc");

    let upstream = Arc::new(MutateUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc,
        OpenApiConfig {
            enable_mutations: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build connector");

    let scope_for = |tenant: &str| {
        let mut s = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        s.tenant_id = tenant.to_owned();
        s.request_id = format!("req-{tenant}");
        s
    };
    let mutate_req = |sku: &str, idem_key: &str| MutateRequest {
        operation: "createOrder".to_owned(),
        arguments: Some(json_struct(&json!({ "input": { "sku": sku } }))),
        ctx: Some(gap_proto::ngc::v1::CallContext {
            idempotency_key: idem_key.to_owned(),
            ..gap_proto::ngc::v1::CallContext::default()
        }),
        dry_run: false,
        ..MutateRequest::default()
    };

    // 1. tenant-a executes createOrder with idempotency_key="shared-idem-key".
    let resp_a1 = conn
        .mutate(
            mutate_req("SKU-1", "shared-idem-key"),
            scope_for("tenant-a"),
        )
        .await
        .expect("tenant-a first call");
    assert!(!resp_a1.was_replayed);
    assert_eq!(resp_a1.compensation_token, "order-1");
    assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

    // 2. Same tenant-a replay with matching args must hit cache and not call upstream.
    let resp_a2 = conn
        .mutate(
            mutate_req("SKU-1", "shared-idem-key"),
            scope_for("tenant-a"),
        )
        .await
        .expect("tenant-a replay");
    assert!(resp_a2.was_replayed);
    assert_eq!(resp_a2.compensation_token, "order-1");
    assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

    // 3. tenant-b with identical idempotency_key and matching args must execute upstream independently.
    let resp_b = conn
        .mutate(
            mutate_req("SKU-1", "shared-idem-key"),
            scope_for("tenant-b"),
        )
        .await
        .expect("tenant-b matching args must execute independently");
    assert!(!resp_b.was_replayed);
    assert_eq!(resp_b.compensation_token, "order-2");
    assert_eq!(upstream.calls.load(Ordering::Acquire), 2);

    // 4. tenant-c with identical idempotency_key and differing args must execute upstream independently (no cross-tenant Conflict).
    let resp_c = conn
        .mutate(
            mutate_req("SKU-2", "shared-idem-key"),
            scope_for("tenant-c"),
        )
        .await
        .expect("tenant-c differing args must not collide with tenant-a");
    assert!(!resp_c.was_replayed);
    assert_eq!(resp_c.compensation_token, "order-3");
    assert_eq!(upstream.calls.load(Ordering::Acquire), 3);

    // 5. Same-tenant argument mismatch still rejects with Conflict.
    let err_a_diff = conn
        .mutate(
            mutate_req("SKU-DIFF", "shared-idem-key"),
            scope_for("tenant-a"),
        )
        .await
        .expect_err("same-tenant different args must fail");
    assert_eq!(err_a_diff.code, NgcErrorCode::Conflict);
    assert_eq!(upstream.calls.load(Ordering::Acquire), 3);
}

// spec: INV-10, NGC-030
#[tokio::test]
async fn mutate_idempotency_cache_evicts_oldest_entries_above_capacity() {
    #[derive(Default)]
    struct CountingMutateUpstream {
        calls: AtomicU64,
    }

    impl Upstream for Arc<CountingMutateUpstream> {
        async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            Err(UpstreamError::Transport)
        }

        async fn send_with_method(
            &self,
            _method: &str,
            _req: UpstreamRequest,
            _body: Option<Vec<u8>>,
        ) -> Result<UpstreamResponse, UpstreamError> {
            let seq = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            let resp_bytes =
                serde_json::to_vec(&json!({ "id": format!("item-{seq}") })).expect("json");
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: resp_bytes,
            })
        }
    }

    let doc = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "OrdersApi", "version": "1.0.0" },
        "paths": {
            "/orders": {
                "post": {
                    "operationId": "createOrder",
                    "x-gap-side-effect": "REVERSIBLE",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["sku"],
                                    "properties": { "sku": { "type": "string" } }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": { "id": { "type": "string" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }))
    .expect("serialize openapi doc");

    let upstream = Arc::new(CountingMutateUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc,
        OpenApiConfig {
            enable_mutations: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build connector");

    let deadline = Instant::now() + Duration::from_secs(30);
    let total = 4_100_usize;
    for i in 0..total {
        let mut scope = CallScope::for_test(deadline);
        scope.tenant_id = "tenant-a".to_owned();
        let req = MutateRequest {
            operation: "createOrder".to_owned(),
            arguments: Some(json_struct(
                &json!({ "input": { "sku": format!("sku-{i}") } }),
            )),
            ctx: Some(gap_proto::ngc::v1::CallContext {
                idempotency_key: format!("k-{i}"),
                ..gap_proto::ngc::v1::CallContext::default()
            }),
            dry_run: false,
            ..MutateRequest::default()
        };
        let resp = conn.mutate(req, scope).await.expect("mutate");
        assert!(!resp.was_replayed);
    }
    assert_eq!(upstream.calls.load(Ordering::Acquire), total as u64);

    // Most recent key `k-4099` must still be cached and replay without an upstream call.
    let mut replay_scope = CallScope::for_test(deadline);
    replay_scope.tenant_id = "tenant-a".to_owned();
    let replay_recent = conn
        .mutate(
            MutateRequest {
                operation: "createOrder".to_owned(),
                arguments: Some(json_struct(&json!({ "input": { "sku": "sku-4099" } }))),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "k-4099".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                dry_run: false,
                ..MutateRequest::default()
            },
            replay_scope,
        )
        .await
        .expect("recent replay");
    assert!(replay_recent.was_replayed);
    assert_eq!(upstream.calls.load(Ordering::Acquire), total as u64);

    // Oldest key `k-0` MUST have been evicted above capacity (`4096`), so re-issuing executes upstream.
    let mut evicted_scope = CallScope::for_test(deadline);
    evicted_scope.tenant_id = "tenant-a".to_owned();
    let re_exec_oldest = conn
        .mutate(
            MutateRequest {
                operation: "createOrder".to_owned(),
                arguments: Some(json_struct(&json!({ "input": { "sku": "sku-0" } }))),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "k-0".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                dry_run: false,
                ..MutateRequest::default()
            },
            evicted_scope,
        )
        .await
        .expect("evicted oldest re-executes");
    assert!(
        !re_exec_oldest.was_replayed,
        "k-0 must have been evicted above 4096 capacity"
    );
    assert_eq!(upstream.calls.load(Ordering::Acquire), (total + 1) as u64);
}

// spec: INV-10, NGC-030
#[test]
fn idempotency_cache_evicts_expired_ttl_entries_and_respects_capacity() {
    let mut cache = IdempotencyCache::with_limits(2, Duration::from_secs(60));
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let mk_resp = |tok: &str| MutateResponse {
        result: None,
        outcome: MutationOutcome::OutcomeApplied as i32,
        was_replayed: false,
        compensation_token: tok.to_owned(),
        error: None,
        dry_run_report: None,
    };

    let k1 = ("t1".to_owned(), "op".to_owned(), "k1".to_owned());
    let k2 = ("t1".to_owned(), "op".to_owned(), "k2".to_owned());
    let k3 = ("t1".to_owned(), "op".to_owned(), "k3".to_owned());

    cache.insert(k1.clone(), "{\"a\":1}".to_owned(), mk_resp("r1"), t0);
    cache.insert(
        k2.clone(),
        "{\"a\":2}".to_owned(),
        mk_resp("r2"),
        t0 + Duration::from_secs(30),
    );
    // Before TTL expiry, k1 hits and mismatched args fail.
    let hit = cache
        .lookup(&k1, "{\"a\":1}", t0 + Duration::from_secs(59))
        .expect("lookup")
        .expect("k1 cached");
    assert!(hit.was_replayed);
    assert_eq!(hit.compensation_token, "r1");
    let conflict = cache
        .lookup(&k1, "{\"a\":999}", t0 + Duration::from_secs(59))
        .expect_err("arg mismatch must reject");
    assert_eq!(conflict.code, NgcErrorCode::Conflict);

    // At TTL expiry (t0 + 60s), k1 is evicted while k2 (inserted at t0+30s) remains valid.
    assert!(
        cache
            .lookup(&k1, "{\"a\":1}", t0 + Duration::from_secs(60))
            .expect("lookup")
            .is_none()
    );
    let hit_k2 = cache
        .lookup(&k2, "{\"a\":2}", t0 + Duration::from_secs(60))
        .expect("lookup")
        .expect("k2 still valid");
    assert!(hit_k2.was_replayed);

    // Inserting k3 + k1 beyond max_entries=2 evicts oldest k2.
    cache.insert(
        k3.clone(),
        "{\"a\":3}".to_owned(),
        mk_resp("r3"),
        t0 + Duration::from_secs(61),
    );
    cache.insert(
        k1.clone(),
        "{\"a\":1}".to_owned(),
        mk_resp("r1b"),
        t0 + Duration::from_secs(62),
    );
    assert!(
        cache
            .lookup(&k2, "{\"a\":2}", t0 + Duration::from_secs(62))
            .expect("lookup")
            .is_none()
    );
    assert!(
        cache
            .lookup(&k3, "{\"a\":3}", t0 + Duration::from_secs(62))
            .expect("lookup")
            .is_some()
    );
    assert!(
        cache
            .lookup(&k1, "{\"a\":1}", t0 + Duration::from_secs(62))
            .expect("lookup")
            .is_some()
    );
}

// spec: NGC-063, NGC-030, CMP-033
#[tokio::test]
async fn mutate_idempotency_conflict_returns_conflict_and_canonicalizes_signed_zero() {
    #[derive(Default)]
    struct CountingMutateUpstream {
        calls: AtomicU64,
    }

    impl Upstream for Arc<CountingMutateUpstream> {
        async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            Err(UpstreamError::Transport)
        }

        async fn send_with_method(
            &self,
            _method: &str,
            _req: UpstreamRequest,
            _body: Option<Vec<u8>>,
        ) -> Result<UpstreamResponse, UpstreamError> {
            let seq = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            let resp_bytes =
                serde_json::to_vec(&json!({ "id": format!("item-{seq}"), "ok": true }))
                    .expect("json");
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: resp_bytes,
            })
        }
    }

    let doc = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "ItemsApi", "version": "1.0.0" },
        "paths": {
            "/items": {
                "post": {
                    "operationId": "createItem",
                    "x-gap-side-effect": "REVERSIBLE",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {
                                        "name": { "type": "string" },
                                        "price": { "type": ["number", "null"] }
                                    }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": { "type": "string" },
                                            "ok": { "type": "boolean" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }))
    .expect("serialize openapi doc");

    let upstream = Arc::new(CountingMutateUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc,
        OpenApiConfig {
            enable_mutations: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build connector");

    let mk_item_struct = |name: &str, price: f64| {
        let mut input_fields = BTreeMap::new();
        input_fields.insert(
            "name".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue(name.to_owned())),
            },
        );
        input_fields.insert(
            "price".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::NumberValue(price)),
            },
        );
        let mut root = BTreeMap::new();
        root.insert(
            "input".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StructValue(prost_types::Struct {
                    fields: input_fields,
                })),
            },
        );
        prost_types::Struct { fields: root }
    };

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = "tenant-a".to_owned();

    // 1. Initial call with +0.0
    let r1 = conn
        .mutate(
            MutateRequest {
                operation: "createItem".to_owned(),
                arguments: Some(mk_item_struct("alpha", 0.0)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "k-oa-1".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("initial mutate");
    assert!(!r1.was_replayed);
    assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

    // 2. Replay with -0.0 must canonicalize identically to +0.0 and replay without upstream call.
    let r2 = conn
        .mutate(
            MutateRequest {
                operation: "createItem".to_owned(),
                arguments: Some(mk_item_struct("alpha", -0.0)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "k-oa-1".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("-0.0 must canonicalize to +0.0 and replay");
    assert!(r2.was_replayed);
    assert_eq!(r2.compensation_token, "item-1");
    assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

    // 3. Reusing the same idempotency_key with different args must fail with Conflict (GAP_IDEMPOTENCY_CONFLICT).
    let err = conn
        .mutate(
            MutateRequest {
                operation: "createItem".to_owned(),
                arguments: Some(mk_item_struct("beta", 0.0)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "k-oa-1".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                ..MutateRequest::default()
            },
            scope,
        )
        .await
        .expect_err("different args must return Conflict");
    assert_eq!(err.code, NgcErrorCode::Conflict);
    assert_eq!(upstream.calls.load(Ordering::Acquire), 1);
}

// spec: NGC-060
#[tokio::test]
async fn openapi_rejects_non_finite_floats_with_invalid_argument_without_upstream_call() {
    #[derive(Default)]
    struct ZeroCallUpstream {
        calls: AtomicU64,
    }

    impl Upstream for Arc<ZeroCallUpstream> {
        async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&json!([{"id": "1"}])).expect("json"),
            })
        }

        async fn send_with_method(
            &self,
            _method: &str,
            _req: UpstreamRequest,
            _body: Option<Vec<u8>>,
        ) -> Result<UpstreamResponse, UpstreamError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&json!({"id": "1"})).expect("json"),
            })
        }
    }

    let doc = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "FloatGuardApi", "version": "1.0.0" },
        "paths": {
            "/search": {
                "get": {
                    "operationId": "searchItems",
                    "parameters": [
                        { "name": "q", "in": "query", "required": true, "schema": { "type": "string" } },
                        { "name": "minPrice", "in": "query", "required": false, "schema": { "type": ["number", "null"] } }
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": { "application/json": { "schema": { "type": "array", "items": { "type": "object" } } } }
                        }
                    }
                }
            },
            "/items": {
                "post": {
                    "operationId": "createItem",
                    "x-gap-side-effect": "REVERSIBLE",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {
                                        "name": { "type": "string" },
                                        "price": { "type": ["number", "null"] }
                                    }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": { "application/json": { "schema": { "type": "object" } } }
                        }
                    }
                }
            }
        }
    }))
    .expect("serialize doc");

    let upstream = Arc::new(ZeroCallUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc,
        OpenApiConfig {
            enable_mutations: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build connector");

    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));

    // 1. Mutate with NaN in nullable price must reject InvalidArgument with 0 upstream calls.
    let mut input_fields = BTreeMap::new();
    input_fields.insert(
        "name".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StringValue("nan-item".to_owned())),
        },
    );
    input_fields.insert(
        "price".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::NumberValue(f64::NAN)),
        },
    );
    let mut root_fields = BTreeMap::new();
    root_fields.insert(
        "input".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StructValue(prost_types::Struct {
                fields: input_fields,
            })),
        },
    );
    let mut_err = conn
        .mutate(
            MutateRequest {
                operation: "createItem".to_owned(),
                arguments: Some(prost_types::Struct {
                    fields: root_fields,
                }),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect_err("NaN in mutate must fail InvalidArgument");
    assert_eq!(mut_err.code, NgcErrorCode::InvalidArgument);

    // 2. Solo query with +Infinity in nullable minPrice must reject InvalidArgument.
    let mut q_fields = BTreeMap::new();
    q_fields.insert(
        "q".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StringValue("book".to_owned())),
        },
    );
    q_fields.insert(
        "minPrice".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::NumberValue(f64::INFINITY)),
        },
    );
    let q_err = conn
        .query(
            QueryRequest {
                operation: "searchItems".to_owned(),
                arguments: Some(prost_types::Struct { fields: q_fields }),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .expect("+Infinity in solo query must fail InvalidArgument");
    assert_eq!(q_err.code, NgcErrorCode::InvalidArgument);

    // 3. Foreach query with -Infinity in VariableSet must emit InvalidArgument chunk error without calling upstream.
    let mut fv_fields = BTreeMap::new();
    fv_fields.insert(
        "q".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::StringValue("book".to_owned())),
        },
    );
    fv_fields.insert(
        "minPrice".to_owned(),
        prost_types::Value {
            kind: Some(prost_types::value::Kind::NumberValue(f64::NEG_INFINITY)),
        },
    );
    let mut stream = conn
        .query(
            QueryRequest {
                operation: "searchItems".to_owned(),
                foreach: vec![gap_proto::ngc::v1::VariableSet {
                    index: 0,
                    values: Some(prost_types::Struct { fields: fv_fields }),
                }],
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .expect("foreach stream opens");
    let mut saw_invalid_arg = false;
    while let Some(item) = stream.next().await {
        if let Ok(QueryResponse {
            chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Rows(chunk)),
        }) = item
            && let Some(err) = chunk.error
        {
            assert_eq!(err.code, i32::from(NgcErrorCode::InvalidArgument));
            saw_invalid_arg = true;
        }
    }
    assert!(
        saw_invalid_arg,
        "foreach index 0 must fail with InvalidArgument"
    );
    assert_eq!(upstream.calls.load(Ordering::Acquire), 0);
}

// spec: NGC-020, NGC-027, CMP-032
#[tokio::test]
async fn native_foreach_multi_row_per_key_avoids_limit_key_count_truncation_and_flags_cap() {
    struct MultiRowOrdersUpstream;

    impl Upstream for MultiRowOrdersUpstream {
        async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            let query_opt = req.path_and_query.split_once('?').map(|(_, q)| q);
            let mut wanted_customers: Vec<String> = Vec::new();
            let mut limit_val: usize = 100;
            let mut offset_val: usize = 0;
            if let Some(q) = query_opt {
                for pair in q.split('&').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "customer_ids" {
                            for part in v.split(',').filter(|s| !s.is_empty()) {
                                wanted_customers.push(part.to_owned());
                            }
                        } else if k == "limit"
                            && let Ok(lim) = v.parse::<usize>()
                        {
                            limit_val = lim;
                        } else if k == "offset"
                            && let Ok(off) = v.parse::<usize>()
                        {
                            offset_val = off;
                        }
                    }
                }
            }

            let mut all_rows = Vec::new();
            for cid in wanted_customers {
                all_rows.push(json!({ "order_id": format!("{cid}-1"), "customer_id": cid }));
                all_rows.push(json!({ "order_id": format!("{cid}-2"), "customer_id": cid }));
            }
            let sliced: Vec<Value> = all_rows
                .into_iter()
                .skip(offset_val)
                .take(limit_val)
                .collect();

            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&sliced).expect("json"),
            })
        }
    }

    let make_doc = |limit_max: Option<u32>, with_offset: bool| {
        let mut limit_schema = json!({ "type": "integer", "minimum": 1 });
        if let Some(max) = limit_max {
            limit_schema["maximum"] = json!(max);
        }
        let mut params = vec![
            json!({
                "name": "customer_ids",
                "in": "query",
                "required": false,
                "style": "form",
                "explode": false,
                "schema": { "type": "array", "items": { "type": "string" } }
            }),
            json!({
                "name": "limit",
                "in": "query",
                "required": false,
                "schema": limit_schema
            }),
        ];
        if with_offset {
            params.push(json!({
                "name": "offset",
                "in": "query",
                "required": false,
                "schema": { "type": "integer", "minimum": 0 }
            }));
        }
        serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "MultiRowOrders", "version": "1.0.0" },
            "paths": {
                "/orders": {
                    "get": {
                        "operationId": "orders",
                        "parameters": params,
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "array", "items": { "type": "object" } }
                                    }
                                }
                            }
                        }
                    }
                },
                "/orders_by_customer/{customer_id}": {
                    "get": {
                        "operationId": "ordersByCustomer",
                        "x-gap-in-param": {
                            "path": "/orders",
                            "param": "customer_ids",
                            "key_field": "customer_id",
                            "max_batch_size": 10
                        },
                        "parameters": [
                            {
                                "name": "customer_id",
                                "in": "path",
                                "required": true,
                                "schema": { "type": "string" }
                            }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "array", "items": { "type": "object" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize doc")
    };

    let make_sets = || {
        vec![
            VariableSet {
                index: 0,
                values: Some(json_struct(&json!({ "customer_id": "c1" }))),
            },
            VariableSet {
                index: 1,
                values: Some(json_struct(&json!({ "customer_id": "c2" }))),
            },
        ]
    };

    // 1. No `limit.maximum`, no `offset`: must NOT inject `limit=key_count` (2), so all 4 rows arrive.
    let conn_unbounded = OpenApiConnector::from_document_bytes(
        &make_doc(None, false),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        MultiRowOrdersUpstream,
    )
    .expect("build unbounded");
    let (chunks1, complete1) = collect_stream(
        conn_unbounded
            .query(
                QueryRequest {
                    operation: "ordersByCustomer".to_owned(),
                    foreach: make_sets(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("start unbounded"),
    )
    .await
    .expect("finish unbounded");
    let by_idx1: BTreeMap<u32, _> = chunks1.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx1[&0].rows.len(), 2);
    assert_eq!(by_idx1[&1].rows.len(), 2);
    assert_eq!(complete1.rows_total, 4);
    assert!(!complete1.truncated);

    // 2. Tight `limit.maximum = 2` and NO `offset`: upstream truncates at 2 rows; must flag `truncated = true`.
    let conn_capped_no_offset = OpenApiConnector::from_document_bytes(
        &make_doc(Some(2), false),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        MultiRowOrdersUpstream,
    )
    .expect("build capped no-offset");
    let (_chunks2, complete2) = collect_stream(
        conn_capped_no_offset
            .query(
                QueryRequest {
                    operation: "ordersByCustomer".to_owned(),
                    foreach: make_sets(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("start capped no-offset"),
    )
    .await
    .expect("finish capped no-offset");
    assert!(
        complete2.truncated,
        "hit upstream limit cap without offset pagination must set Complete.truncated = true"
    );

    // 3. Tight `limit.maximum = 2` WITH `offset`: paginates across pages and returns all 4 rows untruncated.
    let conn_capped_with_offset = OpenApiConnector::from_document_bytes(
        &make_doc(Some(2), true),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        MultiRowOrdersUpstream,
    )
    .expect("build capped with-offset");
    let (chunks3, complete3) = collect_stream(
        conn_capped_with_offset
            .query(
                QueryRequest {
                    operation: "ordersByCustomer".to_owned(),
                    foreach: make_sets(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("start capped with-offset"),
    )
    .await
    .expect("finish capped with-offset");
    let by_idx3: BTreeMap<u32, _> = chunks3.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx3[&0].rows.len(), 2);
    assert_eq!(by_idx3[&1].rows.len(), 2);
    assert_eq!(complete3.rows_total, 4);
    assert!(!complete3.truncated);
}

// spec: NGC-020, NGC-027, CMP-032
#[tokio::test]
async fn native_foreach_asymmetric_multi_row_with_limit_eq_key_count_paginates_offset_and_flags_truncation()
 {
    struct AsymmetricMultiRowUpstream {
        c2_rows: usize,
    }

    impl Upstream for AsymmetricMultiRowUpstream {
        async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            let query_opt = req.path_and_query.split_once('?').map(|(_, q)| q);
            let mut wanted_customers: Vec<String> = Vec::new();
            let mut limit_val: usize = 100;
            let mut offset_val: usize = 0;
            if let Some(q) = query_opt {
                for pair in q.split('&').filter(|s| !s.is_empty()) {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "customer_ids" {
                            for part in v.split(',').filter(|s| !s.is_empty()) {
                                wanted_customers.push(part.to_owned());
                            }
                        } else if k == "limit"
                            && let Ok(lim) = v.parse::<usize>()
                        {
                            limit_val = lim;
                        } else if k == "offset"
                            && let Ok(off) = v.parse::<usize>()
                        {
                            offset_val = off;
                        }
                    }
                }
            }

            // Build asymmetric rows: `c1` has 1 row, `c2` has `self.c2_rows` rows.
            // Page 1 (`offset=0, limit=2`) returns `[c1-1, c2-1]` (1 row per key!).
            let mut all_rows = Vec::new();
            for cid in &wanted_customers {
                if cid == "c1" {
                    all_rows.push(json!({ "order_id": "c1-1", "customer_id": "c1" }));
                }
            }
            for cid in &wanted_customers {
                if cid == "c2" && self.c2_rows >= 1 {
                    all_rows.push(json!({ "order_id": "c2-1", "customer_id": "c2" }));
                }
            }
            for cid in &wanted_customers {
                if cid == "c2" {
                    for idx in 2..=self.c2_rows {
                        all_rows
                            .push(json!({ "order_id": format!("c2-{idx}"), "customer_id": "c2" }));
                    }
                }
            }

            let sliced: Vec<Value> = all_rows
                .into_iter()
                .skip(offset_val)
                .take(limit_val)
                .collect();

            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&sliced).expect("json"),
            })
        }
    }

    let make_doc = |with_offset: bool| {
        let mut params = vec![
            json!({
                "name": "customer_ids",
                "in": "query",
                "required": false,
                "style": "form",
                "explode": false,
                "schema": { "type": "array", "items": { "type": "string" } }
            }),
            json!({
                "name": "limit",
                "in": "query",
                "required": false,
                "schema": { "type": "integer", "minimum": 1, "maximum": 2 }
            }),
        ];
        if with_offset {
            params.push(json!({
                "name": "offset",
                "in": "query",
                "required": false,
                "schema": { "type": "integer", "minimum": 0 }
            }));
        }
        serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "AsymmetricMultiRowOrders", "version": "1.0.0" },
            "paths": {
                "/orders": {
                    "get": {
                        "operationId": "orders",
                        "parameters": params,
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "array", "items": { "type": "object" } }
                                    }
                                }
                            }
                        }
                    }
                },
                "/orders_by_customer/{customer_id}": {
                    "get": {
                        "operationId": "ordersByCustomer",
                        "x-gap-in-param": {
                            "path": "/orders",
                            "param": "customer_ids",
                            "key_field": "customer_id",
                            "max_batch_size": 10
                        },
                        "parameters": [
                            {
                                "name": "customer_id",
                                "in": "path",
                                "required": true,
                                "schema": { "type": "string" }
                            }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "array", "items": { "type": "object" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize doc")
    };

    let make_sets = || {
        vec![
            VariableSet {
                index: 0,
                values: Some(json_struct(&json!({ "customer_id": "c1" }))),
            },
            VariableSet {
                index: 1,
                values: Some(json_struct(&json!({ "customer_id": "c2" }))),
            },
        ]
    };

    // 1. With `offset` and asymmetric keys (`c1`=1 row, `c2`=2 rows) at `limit.maximum == key_count == 2`:
    //    must paginate to page 2 and return all 3 rows untruncated across 2 upstream calls.
    let conn_with_offset = OpenApiConnector::from_document_bytes(
        &make_doc(true),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        AsymmetricMultiRowUpstream { c2_rows: 2 },
    )
    .expect("build conn_with_offset");
    let (chunks1, complete1) = collect_stream(
        conn_with_offset
            .query(
                QueryRequest {
                    operation: "ordersByCustomer".to_owned(),
                    foreach: make_sets(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("start conn_with_offset"),
    )
    .await
    .expect("finish conn_with_offset");
    let by_idx1: BTreeMap<u32, _> = chunks1.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx1[&0].rows.len(), 1);
    assert_eq!(by_idx1[&1].rows.len(), 2);
    assert_eq!(complete1.rows_total, 3);
    assert!(!complete1.truncated);
    assert_eq!(complete1.upstream_calls, 2);

    // 2. Without `offset` and asymmetric keys (`c1`=1 row, `c2`=2 rows) at `limit.maximum == key_count == 2`:
    //    cannot paginate further and must report `truncated == true` with 2 rows.
    let conn_no_offset = OpenApiConnector::from_document_bytes(
        &make_doc(false),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        AsymmetricMultiRowUpstream { c2_rows: 2 },
    )
    .expect("build conn_no_offset");
    let (chunks2, complete2) = collect_stream(
        conn_no_offset
            .query(
                QueryRequest {
                    operation: "ordersByCustomer".to_owned(),
                    foreach: make_sets(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("start conn_no_offset"),
    )
    .await
    .expect("finish conn_no_offset");
    let by_idx2: BTreeMap<u32, _> = chunks2.iter().map(|c| (c.foreach_index, c)).collect();
    assert_eq!(by_idx2[&0].rows.len(), 1);
    assert_eq!(by_idx2[&1].rows.len(), 1);
    assert_eq!(complete2.rows_total, 2);
    assert!(complete2.truncated);
    assert_eq!(complete2.upstream_calls, 1);

    // 3. With `offset` and >32 full pages (`c1`=1 row, `c2`=65 rows at `limit.maximum == 2`):
    //    caps at MAX_NATIVE_BATCH_PAGES (32 calls, 64 rows) and marks `truncated == true`.
    let conn_cap = OpenApiConnector::from_document_bytes(
        &make_doc(true),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        AsymmetricMultiRowUpstream { c2_rows: 65 },
    )
    .expect("build conn_cap");
    let (_chunks3, complete3) = collect_stream(
        conn_cap
            .query(
                QueryRequest {
                    operation: "ordersByCustomer".to_owned(),
                    foreach: make_sets(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("start conn_cap"),
    )
    .await
    .expect("finish conn_cap");
    assert_eq!(complete3.rows_total, 64);
    assert!(complete3.truncated);
    assert_eq!(complete3.upstream_calls, 32);
}

// spec: NGC-020, NGC-027, NGC-096
#[tokio::test]
async fn native_foreach_404_reports_upstream_error_instead_of_empty_rows() {
    let make_doc = || {
        serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "Batch404", "version": "1.0.0" },
            "paths": {
                "/items": {
                    "get": {
                        "operationId": "listItems",
                        "parameters": [
                            {
                                "name": "ids",
                                "in": "query",
                                "schema": { "type": "array", "items": { "type": "integer" } }
                            },
                            {
                                "name": "limit",
                                "in": "query",
                                "schema": { "type": "integer", "minimum": 1, "maximum": 2 }
                            },
                            {
                                "name": "offset",
                                "in": "query",
                                "schema": { "type": "integer", "minimum": 0 }
                            }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "id": { "type": "integer" },
                                                    "name": { "type": "string" }
                                                },
                                                "required": ["id"]
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "/items/{id}": {
                    "get": {
                        "operationId": "getItem",
                        "parameters": [
                            {
                                "name": "id",
                                "in": "path",
                                "required": true,
                                "schema": { "type": "integer" }
                            }
                        ],
                        "x-gap-in-param": {
                            "path": "/items",
                            "param": "ids",
                            "key_field": "id",
                            "max_batch_size": 2
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "properties": {
                                                    "id": { "type": "integer" },
                                                    "name": { "type": "string" }
                                                },
                                                "required": ["id"]
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize doc")
    };

    // 1. Initial native batch HTTP 404 -> UPSTREAM_ERROR on both slots in that batch,
    //    while sibling batch succeeds cleanly.
    struct Batch404Upstream {
        fail_on_offset_page: bool,
    }

    impl Upstream for Batch404Upstream {
        async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            if self.fail_on_offset_page {
                if req.path_and_query.contains("offset=2") {
                    return Ok(UpstreamResponse {
                        status: StatusCode::NOT_FOUND,
                        headers,
                        body: b"{\"error\":\"page missing\"}".to_vec(),
                    });
                }
                return Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&json!([
                        { "id": 1, "name": "a1" },
                        { "id": 2, "name": "b1" }
                    ]))
                    .expect("json"),
                });
            }
            if req.path_and_query.contains("ids=1") {
                return Ok(UpstreamResponse {
                    status: StatusCode::NOT_FOUND,
                    headers,
                    body: b"{\"error\":\"batch route missing\"}".to_vec(),
                });
            }
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&json!([{ "id": 3, "name": "ok3" }])).expect("json"),
            })
        }
    }

    let conn_initial = OpenApiConnector::from_document_bytes(
        &make_doc(),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Batch404Upstream {
            fail_on_offset_page: false,
        },
    )
    .expect("build conn_initial");
    let (chunks1, _complete1) = collect_stream(
        conn_initial
            .query(
                QueryRequest {
                    operation: "getItem".to_owned(),
                    foreach: vec![
                        VariableSet {
                            index: 0,
                            values: Some(json_struct(&json!({ "id": 1 }))),
                        },
                        VariableSet {
                            index: 1,
                            values: Some(json_struct(&json!({ "id": 2 }))),
                        },
                        VariableSet {
                            index: 2,
                            values: Some(json_struct(&json!({ "id": 3 }))),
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

    let by_idx1: BTreeMap<u32, _> = chunks1.iter().map(|c| (c.foreach_index, c)).collect();
    for failed_idx in [0_u32, 1] {
        let err = by_idx1[&failed_idx]
            .error
            .as_ref()
            .expect("native batch 404 must emit per-index error, never silent empty rows");
        assert_eq!(
            err.code,
            gap_proto::ngc::v1::ErrorCode::UpstreamError as i32
        );
        assert!(by_idx1[&failed_idx].last_for_index);
    }
    assert!(by_idx1[&2].error.is_none());
    assert_eq!(by_idx1[&2].rows.len(), 1);

    // 2. Offset page 2 returning HTTP 404 -> UPSTREAM_ERROR on every slot in that group.
    let conn_page2 = OpenApiConnector::from_document_bytes(
        &make_doc(),
        OpenApiConfig::default(),
        &StaticCredentialSource::new(),
        Batch404Upstream {
            fail_on_offset_page: true,
        },
    )
    .expect("build conn_page2");
    let (chunks2, _complete2) = collect_stream(
        conn_page2
            .query(
                QueryRequest {
                    operation: "getItem".to_owned(),
                    foreach: vec![
                        VariableSet {
                            index: 0,
                            values: Some(json_struct(&json!({ "id": 1 }))),
                        },
                        VariableSet {
                            index: 1,
                            values: Some(json_struct(&json!({ "id": 2 }))),
                        },
                    ],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("page2 foreach starts"),
    )
    .await
    .expect("page2 foreach completes");

    let by_idx2: BTreeMap<u32, _> = chunks2.iter().map(|c| (c.foreach_index, c)).collect();
    for failed_idx in [0_u32, 1] {
        let err = by_idx2[&failed_idx]
            .error
            .as_ref()
            .expect("native batch page 2 HTTP 404 must fail group slots with UpstreamError");
        assert_eq!(
            err.code,
            gap_proto::ngc::v1::ErrorCode::UpstreamError as i32
        );
    }
}

// spec: GQL-004, NGC-012
#[test]
fn invalid_x_gap_compensate_identifier_is_rejected() {
    let doc = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "CompApi", "version": "1.0.0" },
        "paths": {
            "/orders": {
                "post": {
                    "operationId": "createOrder",
                    "x-gap-compensate": "bad\") @evil(x: \"1",
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    }))
    .expect("json");
    let parsed = OpenApiDocument::parse(&doc).expect("parse");
    let err = extract_operations_with_options(&parsed, None, true)
        .expect_err("invalid x-gap-compensate must fail extraction");
    assert!(err.to_string().contains("x-gap-compensate"));
}

// spec: NGC-032, INV-09
#[tokio::test]
async fn irreversible_mutation_requires_valid_v2_approval_proof_and_blocks_replay() {
    use gap_sec::authn::crypto::{Ed25519SigningKey, base64url_encode};

    #[derive(Default)]
    struct CountingUpstream(AtomicU64);

    impl Upstream for Arc<CountingUpstream> {
        async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            Err(UpstreamError::Transport)
        }

        async fn send_with_method(
            &self,
            _method: &str,
            _req: UpstreamRequest,
            _body: Option<Vec<u8>>,
        ) -> Result<UpstreamResponse, UpstreamError> {
            let seq = self.0.fetch_add(1, Ordering::AcqRel) + 1;
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&json!({ "id": format!("del-{seq}") })).expect("json"),
            })
        }
    }

    let doc = serde_json::to_vec(&json!({
        "openapi": "3.1.0",
        "info": { "title": "DangerApi", "version": "1.0.0" },
        "paths": {
            "/orders": {
                "post": {
                    "operationId": "deleteAll",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["reason"],
                                    "properties": { "reason": { "type": "string" } }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": { "id": { "type": "string" } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }))
    .expect("json");

    let sk = Ed25519SigningKey::from_seed([7_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");

    let sign = |tenant: &str,
                branch: &str,
                approval_id: &str,
                op: &str,
                args: &Value,
                idem: &str,
                secs_offset: i64| {
        let now_ms = current_unix_ms() + secs_offset * 1_000;
        let ts = prost_types::Timestamp {
            seconds: now_ms.div_euclid(1_000),
            nanos: i32::try_from(now_ms.rem_euclid(1_000) * 1_000_000).unwrap_or(0),
        };
        let args_hash = approval_args_hash(op, &canonicalize_json_for_hash(args));
        let msg = approval_proof_signing_bytes_v2(
            tenant,
            branch,
            approval_id,
            "human-reviewer",
            &ts,
            op,
            args_hash,
            idem,
        );
        let sig = sk.sign(&msg).expect("sign");
        ApprovalProof {
            approval_id: approval_id.to_owned(),
            decided_by: "human-reviewer".to_owned(),
            decided_at: Some(ts),
            signature: base64url_encode(&sig),
        }
    };

    let upstream_no_key = Arc::new(CountingUpstream::default());
    let conn_no_key = OpenApiConnector::from_document_bytes(
        &doc,
        OpenApiConfig {
            enable_mutations: true,
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&upstream_no_key),
    )
    .expect("build no-key connector");
    let args = json!({ "input": { "reason": "cleanup" } });
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = "tenant-a".to_owned();
    let proof_ok = sign(
        "tenant-a",
        DEFAULT_CONNECTOR_ID,
        "apr-1",
        "deleteAll",
        &args,
        "idem-1",
        0,
    );

    // 1. Fails closed when verifying key is unset.
    let err_unset = conn_no_key
        .mutate(
            MutateRequest {
                operation: "deleteAll".to_owned(),
                arguments: Some(json_struct(&args)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                approval: Some(proof_ok.clone()),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect_err("unset key must fail closed");
    assert_eq!(err_unset.code, NgcErrorCode::FailedPrecondition);
    assert_eq!(upstream_no_key.0.load(Ordering::Acquire), 0);

    let upstream = Arc::new(CountingUpstream::default());
    let conn = OpenApiConnector::from_document_bytes(
        &doc,
        OpenApiConfig {
            enable_mutations: true,
            approval_verifying_key: Some(vk),
            ..OpenApiConfig::default()
        },
        &StaticCredentialSource::new(),
        Arc::clone(&upstream),
    )
    .expect("build keyed connector");

    // 2. Missing approval fails PermissionDenied.
    let err_missing = conn
        .mutate(
            MutateRequest {
                operation: "deleteAll".to_owned(),
                arguments: Some(json_struct(&args)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect_err("missing proof must fail");
    assert_eq!(err_missing.code, NgcErrorCode::PermissionDenied);

    // 3. Expired proof fails PermissionDenied.
    let expired = sign(
        "tenant-a",
        DEFAULT_CONNECTOR_ID,
        "apr-exp",
        "deleteAll",
        &args,
        "idem-exp",
        -(DEFAULT_MAX_APPROVAL_TTL_MS / 1_000 + 60),
    );
    let err_exp = conn
        .mutate(
            MutateRequest {
                operation: "deleteAll".to_owned(),
                arguments: Some(json_struct(&args)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "idem-exp".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                approval: Some(expired),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect_err("expired proof must fail");
    assert_eq!(err_exp.code, NgcErrorCode::PermissionDenied);

    // 4. Valid proof executes once.
    let ok = conn
        .mutate(
            MutateRequest {
                operation: "deleteAll".to_owned(),
                arguments: Some(json_struct(&args)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                approval: Some(proof_ok.clone()),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("valid v2 proof must succeed");
    assert!(!ok.was_replayed);
    assert_eq!(upstream.0.load(Ordering::Acquire), 1);

    // 5. Reusing same approval_id with a different idempotency_key is rejected.
    let err_replay = conn
        .mutate(
            MutateRequest {
                operation: "deleteAll".to_owned(),
                arguments: Some(json_struct(&args)),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: "idem-2".to_owned(),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                approval: Some(proof_ok),
                ..MutateRequest::default()
            },
            scope,
        )
        .await
        .expect_err("reused approval must fail");
    assert_eq!(err_replay.code, NgcErrorCode::PermissionDenied);
    assert_eq!(upstream.0.load(Ordering::Acquire), 1);
}
