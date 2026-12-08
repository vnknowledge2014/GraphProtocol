//! Loopback Master <-> Child multi-node federation, A2A v1.0 task delegation,
//! `Query.gap.decide`, and embeddable `gap_server::embed::EmbeddedGatewayBuilder` E2E tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Request as AxumRequest;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::routing::post;
use futures_util::stream;
use gap_core::config::GapConfig;
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, DescribeResponse, Limits,
    MutateResponse, MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol,
    QueryResponse, RowSetChunk, SideEffectHint, query_response,
};
use gap_s1::candle::Precision;
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::embed::EmbeddedGatewayBuilder;
use gap_server::wiring_s1::S1BackendMode;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

const CHILD_SERVICE_KEY: &str = "gap_e2e_child_service_key_01";
const MASTER_CALLER_KEY: &str = "gap_e2e_master_caller_key_01";

fn catalog_items_payload() -> Vec<Map<String, Value>> {
    vec![
        json!({ "id": "book-1", "title": "Graph Agent Protocol Handbook" })
            .as_object()
            .unwrap()
            .clone(),
        json!({ "id": "book-2", "title": "Zero-Trust Federation Guide" })
            .as_object()
            .unwrap()
            .clone(),
    ]
}

fn build_catalog_connector() -> MockConnector {
    let sdl = r#"
        type CatalogItem { id: ID! title: String! }
        type Query {
            catalog_items: [CatalogItem!]! @cost(weight: 1)
        }
    "#;
    let desc = ConnectorDescription {
        connector_id: "catalog".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Grpc as i32,
        spec_hash: "21".repeat(32),
        capabilities: Some(ProtoCapabilities {
            foreach_batch: true,
            idempotency: true,
            dry_run: true,
            explain: true,
            ..ProtoCapabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 16,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![OperationDescriptor {
            name: "catalog_items".to_owned(),
            kind: OpKind::Query as i32,
            description: "List catalog items on child node".to_owned(),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            cost_weight: 1,
            ..OperationDescriptor::default()
        }],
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
        .on_query(|req, _scope| {
            let rows = if req.operation.contains("catalog_items") {
                catalog_items_payload()
                    .into_iter()
                    .map(|m| json_map_to_prost_struct(&m))
                    .collect()
            } else {
                Vec::new()
            };
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows,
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

async fn spawn_mock_sts(
    service_token: &'static str,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/token",
        post(move || async move {
            axum::Json(json!({
                "access_token": service_token,
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": 300
            }))
        }),
    );
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

async fn http_post_json(
    client: &Client<HttpConnector, Body>,
    url: String,
    bearer: Option<&str>,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, content_type)
        .header(
            ACCEPT,
            "application/json, application/graphql-response+json",
        );
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(Body::new(resp.into_body()), 2 * 1024 * 1024)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        json!({
            "rawBody": String::from_utf8_lossy(&bytes).into_owned()
        })
    });
    (status, parsed)
}

fn permissive_dev_cedar_policy() -> &'static str {
    r#"
        permit (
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

// spec: FED-002, FED-008, CMP-021, CMP-024, GQL-025, RTE-050, INV-17, INV-20
#[tokio::test]
async fn embedded_master_child_e2e_federation_a2a_decide_and_loop_guard() {
    let child_dir = TempDir::new().unwrap();
    let master_dir = TempDir::new().unwrap();

    // Bind Child listener first so Master and Child A2A card both know exact port.
    let child_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let child_addr = child_listener.local_addr().unwrap();
    let child_service_hash = hex_encode(&blake3_hash(CHILD_SERVICE_KEY.as_bytes()));

    let child_toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[federation]
node_id = "child-node"
max_hops = 4

[[api_keys]]
id = "child-service"
key_hash = "{child_service_hash}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:schema"]
"#
    );
    let child_cfg = GapConfig::from_toml_str(&child_toml).unwrap();
    let child_gw = EmbeddedGatewayBuilder::from_config(child_cfg)
        .with_base_dir(child_dir.path())
        .with_sqlite_path(child_dir.path().join("state/child.db"))
        .with_branch("catalog", TrustTier::T1, build_catalog_connector())
        .unwrap()
        .with_peer_inbound(true)
        .with_peer_inbound_require_mtls(false)
        .with_a2a_base_url(format!("http://{child_addr}"))
        .with_cedar_policy(permissive_dev_cedar_policy())
        .unwrap()
        .build()
        .await
        .unwrap();

    let recorded_auth_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_headers = Arc::clone(&recorded_auth_headers);
    let child_router =
        child_gw
            .into_router()
            .layer(middleware::from_fn(move |req: AxumRequest, next: Next| {
                let log = Arc::clone(&captured_headers);
                async move {
                    if let Some(auth_val) = req.headers().get(AUTHORIZATION)
                        && let Ok(s) = auth_val.to_str()
                    {
                        log.lock().unwrap().push(s.to_owned());
                    }
                    next.run(req).await
                }
            }));
    let child_srv = tokio::spawn(async move {
        let _ = axum::serve(child_listener, child_router).await;
    });

    let (sts_addr, sts_srv) = spawn_mock_sts(CHILD_SERVICE_KEY).await;

    let master_caller_hash = hex_encode(&blake3_hash(MASTER_CALLER_KEY.as_bytes()));
    let master_toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[federation]
node_id = "master-node"
max_hops = 4

[federation.token_exchange]
endpoint = "http://{sts_addr}/token"
client_id = "master-node"

[[api_keys]]
id = "master-caller"
key_hash = "{master_caller_hash}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:schema"]

[[branches]]
id = "child_peer"
protocol = "peer"
trust = "T1"

[branches.peer]
endpoint = "http://{child_addr}"
transport = "http"
allow_insecure = true
needs_end_user_delegation = true
resource_indicator = "urn:gap:peer:child"

[[branches]]
id = "child_a2a"
protocol = "a2a"
trust = "T1"

[branches.a2a]
url = "http://{child_addr}/a2a"
allow_loopback = true

[branches.a2a.auth]
kind = "bearer"
secret = "env://GAP_E2E_CHILD_A2A_KEY"
"#
    );
    let master_cfg = GapConfig::from_toml_str(&master_toml).unwrap();
    let master_gw = EmbeddedGatewayBuilder::from_config(master_cfg)
        .with_base_dir(master_dir.path())
        .with_sqlite_path(master_dir.path().join("state/master.db"))
        .with_env("GAP_E2E_CHILD_A2A_KEY", CHILD_SERVICE_KEY)
        .with_s1_mode(S1BackendMode::CalibratedInMemory {
            precision: Precision::F32,
        })
        .with_cedar_policy(permissive_dev_cedar_policy())
        .unwrap()
        .build()
        .await
        .unwrap();

    let master_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = master_listener.local_addr().unwrap();
    let master_srv = tokio::spawn(async move {
        let _ = axum::serve(master_listener, master_gw.into_router()).await;
    });

    let http_client: Client<HttpConnector, Body> =
        Client::builder(TokioExecutor::new()).build_http();

    // 1) Master <-> Child NGC peer GraphQL query + Zero Bearer Passthrough (`FED-002`, `FED-008`, `INV-15`).
    let (peer_status, peer_body) = http_post_json(
        &http_client,
        format!("http://{master_addr}/graphql"),
        Some(MASTER_CALLER_KEY),
        "application/json",
        &[],
        json!({ "query": "{ child_peer_catalog_catalog_items { id title } }" }),
    )
    .await;
    assert_eq!(peer_status, StatusCode::OK, "peer query: {peer_body}");
    assert_eq!(
        peer_body["data"]["child_peer_catalog_catalog_items"][0]["id"], "book-1",
        "unexpected peer response: {peer_body}"
    );
    assert_eq!(
        peer_body["data"]["child_peer_catalog_catalog_items"][1]["title"],
        "Zero-Trust Federation Guide"
    );

    // 2) Master `submitTask` delegate step targeting `[branches.a2a]` Child branch (`CMP-024`).
    let (del_status, del_body) = http_post_json(
        &http_client,
        format!("http://{master_addr}/graphql"),
        Some(MASTER_CALLER_KEY),
        "application/json",
        &[],
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "d1", delegate: { branch: "child_a2a", message: { gapql: "{ catalog_items { id title } }" } } }] }) { id state steps { id state result error { code message } } } } }"#
        }),
    )
    .await;
    assert_eq!(del_status, StatusCode::OK, "delegate task: {del_body}");
    let task_view = &del_body["data"]["gap"]["submitTask"];
    assert_eq!(
        task_view["state"], "COMPLETED",
        "delegated task should complete: {del_body}"
    );
    assert_eq!(task_view["steps"][0]["state"], "COMPLETED");
    let step_res_str = task_view["steps"][0]["result"].to_string();
    assert!(
        step_res_str.contains("book-1") && step_res_str.contains("book-2"),
        "delegated A2A task result must carry Child data: {del_body}"
    );

    // Verify Child NEVER received MASTER_CALLER_KEY and DID receive CHILD_SERVICE_KEY (`FED-008`, `INV-15`).
    {
        let headers = recorded_auth_headers.lock().unwrap();
        assert!(
            headers
                .iter()
                .any(|h| h == &format!("Bearer {CHILD_SERVICE_KEY}")),
            "expected Child service token exchange/auth header: {headers:?}"
        );
        assert!(
            !headers.iter().any(|h| h.contains(MASTER_CALLER_KEY)),
            "caller bearer token must NEVER be passed through to Child: {headers:?}"
        );
    }

    // 3) Direct Child `POST /a2a` canonical `SendMessage`, legacy `message/send`, and unknown method list (`CMP-021`, `CMP-024`).
    let a2a_headers = [("a2a-version", "1.0")];
    let (a2a_canon_st, a2a_canon_body) = http_post_json(
        &http_client,
        format!("http://{child_addr}/a2a"),
        Some(CHILD_SERVICE_KEY),
        "application/json",
        &a2a_headers,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "m-e2e-canon",
                    "role": "ROLE_USER",
                    "parts": [{ "data": { "gapql": "{ catalog_items { id title } }" } }]
                },
                "configuration": { "returnImmediately": false }
            }
        }),
    )
    .await;
    assert_eq!(
        a2a_canon_st,
        StatusCode::OK,
        "canonical A2A SendMessage: {a2a_canon_body}"
    );
    assert_eq!(
        a2a_canon_body["result"]["task"]["status"]["state"], "TASK_STATE_COMPLETED",
        "canonical A2A response: {a2a_canon_body}"
    );

    let (a2a_leg_st, a2a_leg_body) = http_post_json(
        &http_client,
        format!("http://{child_addr}/a2a"),
        Some(CHILD_SERVICE_KEY),
        "application/json",
        &a2a_headers,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "message/send",
            "params": {
                "message": {
                    "messageId": "m-e2e-legacy",
                    "role": "ROLE_USER",
                    "parts": [{ "data": { "gapql": "{ catalog_items { id title } }" } }]
                },
                "configuration": { "returnImmediately": false }
            }
        }),
    )
    .await;
    assert_eq!(
        a2a_leg_st,
        StatusCode::OK,
        "legacy A2A message/send: {a2a_leg_body}"
    );
    assert_eq!(
        a2a_leg_body["result"]["task"]["status"]["state"], "TASK_STATE_COMPLETED",
        "legacy A2A response: {a2a_leg_body}"
    );

    let (_a2a_unk_st, a2a_unk_body) = http_post_json(
        &http_client,
        format!("http://{child_addr}/a2a"),
        Some(CHILD_SERVICE_KEY),
        "application/json",
        &a2a_headers,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "nonexistent/method",
            "params": {}
        }),
    )
    .await;
    let unk_err_msg = a2a_unk_body["error"]["message"].as_str().unwrap_or("");
    assert!(
        unk_err_msg.contains("SendMessage") && unk_err_msg.contains("message/send"),
        "unknown method error should list supported methods: {a2a_unk_body}"
    );

    // 4) Master `Query.gap.decide` across CHOICE / SCORE / NOUL with `outputTokens == 0` (`GQL-025`, `RTE-050`, `INV-17`).
    let (decide_st, decide_body) = http_post_json(
        &http_client,
        format!("http://{master_addr}/graphql"),
        Some(MASTER_CALLER_KEY),
        "application/json",
        &[],
        json!({
            "query": r#"
                {
                  gap {
                    decide(input: {
                      state: { branch: "catalog", op: "catalog_items" }
                      questions: [
                        {
                          key: "route"
                          kind: CHOICE
                          instructions: "Select matching catalog capability"
                          criteria: [
                            { key: "catalog_items", description: "List catalog items" }
                            { key: "billing_void", description: "Void billing invoice" }
                          ]
                        }
                        {
                          key: "quality"
                          kind: SCORE
                          instructions: "Rate query specificity from 1 to 5"
                          criteria: [
                            { key: "1", description: "Low specificity" }
                            { key: "5", description: "High specificity" }
                          ]
                        }
                        {
                          key: "allow"
                          kind: NOUL
                          instructions: "Is this read-only operation safe?"
                        }
                      ]
                    }) {
                      status
                      outputTokens
                      inputTokens
                      answers {
                        key
                        kind
                        choice
                        score
                        noul
                        yes
                        probabilities { key probability }
                      }
                    }
                  }
                }
            "#
        }),
    )
    .await;
    assert_eq!(decide_st, StatusCode::OK, "Query.gap.decide: {decide_body}");
    let dec = &decide_body["data"]["gap"]["decide"];
    assert_eq!(dec["status"], "COMPLETED", "decide={decide_body}");
    assert_eq!(dec["outputTokens"], 0);
    assert!(dec["inputTokens"].as_u64().unwrap_or(0) > 0);
    let answers = dec["answers"].as_array().expect("answers array");
    assert_eq!(answers.len(), 3);
    assert!(answers[0]["choice"].as_str().is_some());
    let probs = answers[0]["probabilities"]
        .as_array()
        .expect("choice probabilities");
    let prob_sum: f64 = probs.iter().filter_map(|p| p["probability"].as_f64()).sum();
    assert!(
        (prob_sum - 1.0).abs() < 1e-2,
        "probabilities should sum to ~1.0: {probs:?}"
    );
    assert!(answers[1]["score"].as_f64().is_some());
    assert!(answers[2]["noul"].as_f64().is_some());
    assert!(answers[2]["yes"].is_boolean());

    // 5) `INV-20` loop rejection (`GAP_LOOP_DETECTED`) when Child receives its own `node_id` in `tracePath`.
    let future_deadline = {
        use gap_core::clock::Clock as _;
        gap_core::clock::SystemClock.now_timestamp().unix_millis() + 15_000
    };
    let (loop_st, loop_body) = http_post_json(
        &http_client,
        format!("http://{child_addr}/gap/ngc/v1/Query"),
        Some(CHILD_SERVICE_KEY),
        "application/json",
        &[],
        json!({
            "ctx": {
                "tenantId": "default",
                "requestId": "req-loop-e2e",
                "deadlineUnixMs": future_deadline,
                "remainingCostUnits": 100,
                "hopCount": 1,
                "tracePath": ["child-node"],
                "idempotencyKey": "idem-loop-e2e"
            },
            "operation": "catalog_items",
            "arguments": {}
        }),
    )
    .await;
    assert_eq!(
        loop_st,
        StatusCode::PRECONDITION_FAILED,
        "loop tracePath must reject: {loop_body}"
    );
    assert_eq!(loop_body["details"]["gap_code"], "GAP_LOOP_DETECTED");

    master_srv.abort();
    sts_srv.abort();
    child_srv.abort();
}

// spec: FED-002, FED-013
#[tokio::test]
async fn embedded_gateway_peer_inbound_fails_closed_when_disabled() {
    let closed_dir = TempDir::new().unwrap();
    let child_service_hash = hex_encode(&blake3_hash(CHILD_SERVICE_KEY.as_bytes()));
    let closed_cfg = GapConfig::from_toml_str(&format!(
        r#"
profile = "dev"
[auth]
allow_anonymous = false
[[api_keys]]
id = "child-service"
key_hash = "{child_service_hash}"
tenant = "default"
scopes = ["read:all"]
"#
    ))
    .unwrap();
    let closed_gw = EmbeddedGatewayBuilder::from_config(closed_cfg)
        .with_base_dir(closed_dir.path())
        .with_sqlite_path(closed_dir.path().join("state/closed.db"))
        .with_branch("catalog", TrustTier::T1, build_catalog_connector())
        .unwrap()
        .with_peer_inbound(false)
        .build()
        .await
        .unwrap();
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    let closed_srv = tokio::spawn(async move {
        let _ = axum::serve(closed_listener, closed_gw.into_router()).await;
    });
    let http_client: Client<HttpConnector, Body> =
        Client::builder(TokioExecutor::new()).build_http();
    let (closed_st, closed_body) = http_post_json(
        &http_client,
        format!("http://{closed_addr}/gap/ngc/v1/Describe"),
        Some(CHILD_SERVICE_KEY),
        "application/json",
        &[],
        json!({}),
    )
    .await;
    assert_eq!(
        closed_st,
        StatusCode::FORBIDDEN,
        "peer inbound disabled must fail closed with 403: {closed_body}"
    );
    closed_srv.abort();
}

// spec: FED-013, NGC-030
#[tokio::test]
async fn embedded_gateway_warns_when_mutating_branch_lacks_idempotency() {
    let non_idem_dir = TempDir::new().unwrap();
    let non_idem_desc = ConnectorDescription {
        connector_id: "writer".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Grpc as i32,
        spec_hash: "31".repeat(32),
        capabilities: Some(ProtoCapabilities {
            idempotency: false,
            dry_run: true,
            ..ProtoCapabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 16,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: "type Query { ping: Boolean! @cost(weight: 1) } type Mutation { update_item(id: ID!): Boolean! @cost(weight: 1) }".to_owned(),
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
                name: "update_item".to_owned(),
                kind: OpKind::Mutation as i32,
                description: "mutates state".to_owned(),
                side_effect_hint: SideEffectHint::SeReversible as i32,
                idempotent_hint: false,
                cost_weight: 1,
                ..OperationDescriptor::default()
            },
        ],
        meta: None,
        auth: None,
    };
    let non_idem_conn = MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(non_idem_desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_mutate(|_, _| {
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                ..MutateResponse::default()
            })
        });
    let non_idem_gw = EmbeddedGatewayBuilder::from_config(GapConfig::default())
        .with_base_dir(non_idem_dir.path())
        .with_sqlite_path(non_idem_dir.path().join("state/non-idem.db"))
        .with_branch("writer", TrustTier::T1, non_idem_conn)
        .unwrap()
        .build()
        .await
        .unwrap();
    assert!(
        non_idem_gw
            .warnings()
            .iter()
            .any(|w| w.message.contains("FED-013") && w.message.contains("NGC-030")),
        "expected FED-013/NGC-030 warning for non-idempotent mutating branch: {:?}",
        non_idem_gw.warnings()
    );
}

#[derive(Debug)]
struct LoopbackChildTextAgent;

impl gap_server::A2aTextAgentHandler for LoopbackChildTextAgent {
    fn handle_text_message<'a>(
        &'a self,
        _ctx: &'a gap_core::context::RequestContext,
        intent: &'a str,
        req: &'a gap_server::InboundSendRequest,
    ) -> gap_core::traits::BoxFuture<'a, gap_core::error::GapResult<Option<gap_server::A2aTask>>>
    {
        Box::pin(async move {
            Ok(Some(gap_server::A2aTask {
                id: "child-nlp-1".to_owned(),
                context_id: req.message.context_id.clone().unwrap_or_default(),
                status: gap_server::A2aTaskStatus {
                    state: gap_server::A2aTaskState::Completed,
                    message: None,
                    timestamp: None,
                },
                artifacts: vec![gap_server::A2aArtifact {
                    artifact_id: "art-nlp-1".to_owned(),
                    name: Some("agent".to_owned()),
                    description: None,
                    parts: vec![gap_server::A2aPart::Text {
                        text: format!("child-agent-handled:{intent}"),
                        metadata: std::collections::BTreeMap::new(),
                    }],
                    metadata: std::collections::BTreeMap::new(),
                    extensions: Vec::new(),
                }],
                history: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
            }))
        })
    }
}

// spec: FED-014, CMP-029, INV-20
#[tokio::test]
async fn cmp_029_fed_014_http_dual_mode_a2a_text_agent_and_hot_branch_registration() {
    let dir = TempDir::new().unwrap();
    let child_hash = hex_encode(&blake3_hash(CHILD_SERVICE_KEY.as_bytes()));
    let cfg_toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[federation]
node_id = "child-mesh-v2"
max_hops = 4

[[api_keys]]
id = "child-key"
key_hash = "{child_hash}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:schema"]
"#
    );
    let gw = EmbeddedGatewayBuilder::from_config(GapConfig::from_toml_str(&cfg_toml).unwrap())
        .with_base_dir(dir.path())
        .with_sqlite_path(dir.path().join("state/child-v2.db"))
        .with_branch("catalog", TrustTier::T1, build_catalog_connector())
        .unwrap()
        .with_a2a_text_agent(Arc::new(LoopbackChildTextAgent))
        .with_cedar_policy(permissive_dev_cedar_policy())
        .unwrap()
        .build()
        .await
        .unwrap();

    // Hot-register a dynamic branch while server stays live (`FED-014`).
    let extra_desc = ConnectorDescription {
        connector_id: "playlist".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "44".repeat(32),
        capabilities: Some(ProtoCapabilities {
            idempotency: true,
            ..ProtoCapabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 8,
            max_in_flight: 8,
            max_page_size: 50,
            default_timeout_ms: 5_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl:
            "type Track { id: ID! } type Query { playlist_tracks: [Track!]! @cost(weight: 1) }"
                .to_owned(),
        operations: vec![OperationDescriptor {
            name: "playlist_tracks".to_owned(),
            kind: OpKind::Query as i32,
            description: "List playlist tracks".to_owned(),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            cost_weight: 1,
            ..OperationDescriptor::default()
        }],
        meta: None,
        auth: None,
    };
    let extra_conn = MockConnector::new().on_describe(move |_, _| {
        Ok(DescribeResponse {
            description: Some(extra_desc.clone()),
            ..DescribeResponse::default()
        })
    });
    let next_gen = gw
        .register_branch("playlist", extra_conn, TrustTier::T1)
        .await
        .unwrap();
    assert!(next_gen >= 2);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            gw.into_routes_explicit()
                .fallback(|| async { (StatusCode::OK, "child-ui") }),
        )
        .await;
    });

    let http_client: Client<HttpConnector, Body> =
        Client::builder(TokioExecutor::new()).build_http();

    let (st_text, body_text) = http_post_json(
        &http_client,
        format!("http://{addr}/a2a"),
        Some(CHILD_SERVICE_KEY),
        "application/json",
        &[("a2a-version", "1.0")],
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": "m-http-text",
                    "role": "ROLE_USER",
                    "parts": [{ "text": "summarize library" }]
                }
            }
        }),
    )
    .await;
    assert_eq!(st_text, StatusCode::OK, "{body_text}");
    assert_eq!(body_text["result"]["task"]["id"], "child-nlp-1");
    assert_eq!(
        body_text["result"]["task"]["artifacts"][0]["parts"][0]["text"],
        "child-agent-handled:summarize library"
    );

    srv.abort();
}
