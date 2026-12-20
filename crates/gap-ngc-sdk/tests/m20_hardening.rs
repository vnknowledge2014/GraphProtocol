//! Regression tests for M20 Batch 1B security hardening in `gap-ngc-sdk`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use futures_util::future::BoxFuture;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, Connector, NgcResult};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::{json_to_prost_value, sanitize_error_info, sanitize_proto_error};
use gap_ngc_sdk::foreach::{CanonicalKey, ForeachCollector, ForeachProtocolError};
use gap_ngc_sdk::json::dynamic_from_json_value;
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::peer::{
    ANN_PEER_SUBGRAPH_QUERY, AuthenticatedPeer, HDR_EMBEDDING_SPACE, InboundPeerContext,
    NgcPeerBackend, NgcPeerConfig, NgcPeerService, NoopPeerReceiptHook, PeerAction, PeerAuthInput,
    PeerAuthzDecision, PeerBatchQueryResult, PeerIdentityVerifier, PeerPolicyAuthorizer,
    StaticPeerVerifier, validate_and_advance_inbound_context,
};
use gap_ngc_sdk::stdio::serve_stdio_with_shutdown;
use gap_proto::ngc::v1::query_response::Chunk;
use gap_proto::ngc::v1::{
    CallContext, Complete, DescribeRequest, DescribeResponse, GetTaskRequest, MutateRequest,
    NgcError, QueryRequest, QueryResponse, RowSetChunk,
};
use prost_types::Struct;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct StubPeerBackend;

impl NgcPeerBackend for StubPeerBackend {
    fn describe<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: DescribeRequest,
    ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
        Box::pin(async { Ok(DescribeResponse::default()) })
    }

    fn execute_query_single<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<gap_ngc_sdk::connector::BoxStream<QueryResponse>>> {
        Box::pin(async {
            Ok(Box::pin(futures_util::stream::empty())
                as gap_ngc_sdk::connector::BoxStream<QueryResponse>)
        })
    }

    fn execute_query_batch<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _operation: &'a str,
        _base_req: &'a QueryRequest,
        inputs: Vec<serde_json::Map<String, serde_json::Value>>,
    ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
        Box::pin(async move {
            Ok(PeerBatchQueryResult {
                per_input_rows: inputs.into_iter().map(|_| Ok(Vec::new())).collect(),
                upstream_calls: 1,
                truncated: false,
            })
        })
    }
}

struct SpaceOnlyAuthorizer;

impl PeerPolicyAuthorizer for SpaceOnlyAuthorizer {
    fn authorize<'a>(
        &'a self,
        peer: &'a AuthenticatedPeer,
        _action: PeerAction,
        _operation: &'a str,
        _ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
        let scopes = peer.scopes.clone();
        Box::pin(async move {
            Ok(PeerAuthzDecision {
                allowed: true,
                tainted_dataflow: false,
                embedding_space: Some("policy_space".to_owned()),
                effective_scopes: scopes,
            })
        })
    }
}

// spec: NGC-093, FED-020
#[cfg(unix)]
#[test]
fn uds_parent_dir_rejects_shared_system_dirs() {
    for dir in ["/", "/tmp", "/var/tmp", "/private/tmp"] {
        assert!(
            gap_ngc_sdk::uds::ensure_secure_uds_parent_dir(Path::new(dir)).is_err(),
            "must reject shared directory {dir}"
        );
    }
}

// spec: FED-008, FED-010, NGC-052, INV-20
#[tokio::test]
async fn peer_verify_approval_default_denies_and_strict_allowlist_and_context_validation() {
    let peer = AuthenticatedPeer {
        subject: "peer-a".to_owned(),
        tenant_id: "acme".to_owned(),
        spiffe_id: None,
        scopes: vec!["billing:export".to_owned()],
        delegation_chain: Vec::new(),
        verified_via_mtls: false,
        verified_via_token: false,
    };
    let ctx = InboundPeerContext {
        forwarded_ctx: CallContext::default(),
        tenant_id: "acme".to_owned(),
        request_id: "r1".to_owned(),
        traceparent: String::new(),
        snapshot_generation: 0,
        idempotency_key: String::new(),
        tainted_dataflow: false,
        embedding_space: None,
        candidate_embedding_spaces: Vec::new(),
        operation_desc_hash_hint: None,
        receipt_requested: false,
        sanitized_metadata: BTreeMap::new(),
        peer: None,
        pinned_snapshot: None,
    };
    let req = MutateRequest {
        operation: "op".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        SpaceOnlyAuthorizer
            .verify_approval(&peer, &req, &ctx)
            .await
            .expect_err("default verify_approval must fail closed")
            .code,
        NgcErrorCode::PermissionDenied
    );

    // StaticPeerVerifier rejects require_mtls=true when allowlists are empty.
    let verifier = StaticPeerVerifier {
        require_mtls: true,
        ..StaticPeerVerifier::default()
    };
    let scope = CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5));
    let empty_meta = BTreeMap::new();
    assert!(
        verifier
            .verify(PeerAuthInput {
                tls_evidence: None,
                bearer_token: None,
                claimed_tenant_id: "acme",
                claimed_principal: None,
                metadata: &empty_meta,
            })
            .await
            .is_err()
    );

    // Strict inbound context validation.
    let neg_dl = CallContext {
        deadline_unix_ms: -1,
        ..Default::default()
    };
    assert_eq!(
        validate_and_advance_inbound_context(Some(&neg_dl), &scope, Some("acme"), "b", 4, 100, 1)
            .expect_err("neg deadline")
            .code,
        NgcErrorCode::InvalidArgument
    );
    let empty_entry = CallContext {
        hop_count: 1,
        trace_path: vec!["   ".to_owned()],
        ..Default::default()
    };
    assert!(
        validate_and_advance_inbound_context(
            Some(&empty_entry),
            &scope,
            Some("acme"),
            "b",
            4,
            100,
            1
        )
        .is_err()
    );
    let missing_trace = CallContext {
        hop_count: 1,
        trace_path: Vec::new(),
        ..Default::default()
    };
    assert!(
        validate_and_advance_inbound_context(
            Some(&missing_trace),
            &scope,
            Some("acme"),
            "b",
            4,
            100,
            1
        )
        .is_err()
    );
    let short_hop = CallContext {
        hop_count: 1,
        trace_path: vec!["a".to_owned(), "c".to_owned()],
        ..Default::default()
    };
    assert!(
        validate_and_advance_inbound_context(
            Some(&short_hop),
            &scope,
            Some("acme"),
            "b",
            4,
            100,
            1
        )
        .is_err()
    );

    // Header embedding_space conflicting with authorizer decision fails closed;
    // missing subqueries rejected; empty task_id rejected.
    let cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-b".to_owned(),
        require_client_cert: false,
        allow_insecure_no_auth: true,
        subgraph_query_enabled: true,
        max_hops: 4,
        ..NgcPeerConfig::default()
    };
    let svc = NgcPeerService::with_components(
        cfg,
        Arc::new(StubPeerBackend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(SpaceOnlyAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let mut conflict_scope =
        CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5));
    conflict_scope
        .metadata
        .insert(HDR_EMBEDDING_SPACE.to_owned(), "caller_space".to_owned());
    let q_err = match Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(CallContext {
                tenant_id: "acme".to_owned(),
                hop_count: 1,
                trace_path: vec!["agg".to_owned()],
                remaining_cost_units: 100,
                ..Default::default()
            }),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        conflict_scope,
    )
    .await
    {
        Ok(_) => panic!("conflicting embedding_space must fail"),
        Err(e) => e,
    };
    assert_eq!(q_err.code, NgcErrorCode::PermissionDenied);

    let sq_err = match Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(CallContext {
                tenant_id: "acme".to_owned(),
                hop_count: 1,
                trace_path: vec!["agg".to_owned()],
                remaining_cost_units: 100,
                ..Default::default()
            }),
            operation: ANN_PEER_SUBGRAPH_QUERY.to_owned(),
            ..Default::default()
        },
        CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5)),
    )
    .await
    {
        Ok(_) => panic!("missing subqueries must fail"),
        Err(e) => e,
    };
    assert_eq!(sq_err.code, NgcErrorCode::InvalidArgument);

    assert_eq!(
        Connector::get_task(
            &svc,
            GetTaskRequest {
                ctx: Some(CallContext {
                    tenant_id: "acme".to_owned(),
                    hop_count: 1,
                    trace_path: vec!["agg".to_owned()],
                    remaining_cost_units: 100,
                    ..Default::default()
                }),
                task_id: "   ".to_owned(),
            },
            CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5)),
        )
        .await
        .expect_err("empty task_id")
        .code,
        NgcErrorCode::InvalidArgument
    );
}

// spec: NGC-093, NGC-020, SEC-041
#[tokio::test]
async fn stdio_magic_abort_http_ingress_cap_foreach_caps_and_error_redaction_and_depth_limit() {
    // 1. `'G'` magic sniff terminates promptly on `G\n` without waiting for line_timeout.
    let core = Arc::new(ServerCore::new(
        MockConnector::default(),
        ServerConfig::default(),
    ));
    let reader = tokio::io::BufReader::new(std::io::Cursor::new(b"G\n".to_vec()));
    let start = Instant::now();
    let _ = serve_stdio_with_shutdown(core, reader, Vec::new(), CancellationToken::new()).await;
    assert!(start.elapsed() < Duration::from_secs(2));

    // 2. HTTP body-ingress semaphore rejects excess concurrent requests with 429.
    let app = gap_ngc_sdk::http::router(Arc::new(ServerCore::new(
        MockConnector::default(),
        ServerConfig::default().with_max_in_flight(1),
    )));
    let (tx1, rx1) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/gap/ngc/v1/Describe")
        .header("content-type", "application/json")
        .body(Body::from_stream(
            tokio_stream::wrappers::ReceiverStream::new(rx1),
        ))
        .expect("req1");
    let app1 = app.clone();
    let h1 = tokio::spawn(async move { app1.oneshot(req1).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/gap/ngc/v1/Describe")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("req2");
    let resp2 = app.oneshot(req2).await.expect("resp2");
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    drop(tx1);
    let _ = h1.await;

    // 3. ForeachCollector rejects empty chunk, error chunk with rows, and row cap breach.
    let mut c = ForeachCollector::new(1);
    assert!(matches!(
        c.push_response(QueryResponse { chunk: None }),
        Err(ForeachProtocolError::EmptyResponseChunk)
    ));
    let mut c2 = ForeachCollector::new(1);
    assert!(matches!(
        c2.push_response(QueryResponse {
            chunk: Some(Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![Struct::default()],
                error: Some(NgcError {
                    code: 13,
                    message: "boom".to_owned(),
                    ..Default::default()
                }),
                last_for_index: true,
            })),
        }),
        Err(ForeachProtocolError::ErrorChunkWithRows { .. })
    ));
    let mut c3 = ForeachCollector::new(1).with_max_rows(1);
    c3.push_response(QueryResponse {
        chunk: Some(Chunk::Rows(RowSetChunk {
            foreach_index: 0,
            rows: vec![Struct::default()],
            ..Default::default()
        })),
    })
    .expect("first row fits");
    assert!(matches!(
        c3.push_response(QueryResponse {
            chunk: Some(Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: vec![Struct::default()],
                ..Default::default()
            })),
        }),
        Err(ForeachProtocolError::RowLimitExceeded { .. })
    ));
    let mut c_ok = ForeachCollector::new(1);
    c_ok.push_response(QueryResponse {
        chunk: Some(Chunk::Complete(Complete::default())),
    })
    .expect("complete");
    assert!(matches!(
        c_ok.push_response(QueryResponse { chunk: None }),
        Err(ForeachProtocolError::EmptyResponseChunk)
    ));

    // 4. Error sanitization scrubs secrets in message and JSON details leaves.
    let mut details = serde_json::Map::new();
    details.insert(
        "note".to_owned(),
        json!("Bearer secret-tok-123 x-goog-api-key: AIza999 password=hunter2"),
    );
    let mut err = NgcErrorInfo::new(
        NgcErrorCode::Internal,
        "auth failed Bearer secret-msg-456 x-goog-api-key: AIza888",
    );
    err.details = Some(details);
    let clean = sanitize_error_info(err, 4096);
    assert!(!clean.message().contains("secret-msg-456"));
    assert!(!clean.message().contains("AIza888"));
    let clean_note = clean
        .details
        .as_ref()
        .and_then(|d| d.get("note"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(!clean_note.contains("secret-tok-123"), "{clean_note}");
    assert!(!clean_note.contains("AIza999"), "{clean_note}");
    assert!(!clean_note.contains("hunter2"), "{clean_note}");

    let mut proto_details = Struct::default();
    proto_details.fields.insert(
        "api_key".to_owned(),
        json_to_prost_value(&json!("topsecret")),
    );
    proto_details
        .fields
        .insert("ok".to_owned(), json_to_prost_value(&json!("fine")));
    let mut proto_err = NgcError {
        code: 13,
        message: "password=supersecret".to_owned(),
        details: Some(proto_details),
        ..Default::default()
    };
    sanitize_proto_error(&mut proto_err, 4096);
    assert!(!proto_err.message.contains("supersecret"));
    let rendered = format!("{:?}", proto_err.details);
    assert!(!rendered.contains("topsecret"), "{rendered}");

    // 5. Recursion depth cap at 64 in JSON pruning and CanonicalKey.
    let mut deep_json = json!("leaf");
    for _ in 0..70 {
        deep_json = json!({ "nested": deep_json });
    }
    let desc = gap_ngc_sdk::json::message_descriptor::<QueryRequest>().expect("desc");
    assert!(dynamic_from_json_value(&desc, deep_json).is_err());

    let mut deep_struct = Struct::default();
    let mut cur = json_to_prost_value(&json!("leaf"));
    for _ in 0..70 {
        let mut s = Struct::default();
        s.fields.insert("k".to_owned(), cur);
        cur = prost_types::Value {
            kind: Some(prost_types::value::Kind::StructValue(s)),
        };
    }
    deep_struct.fields.insert("root".to_owned(), cur);
    assert!(CanonicalKey::try_from_prost_struct(Some(&deep_struct)).is_err());
}
