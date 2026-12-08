//! Integration tests for `gap-server` M15 (`FED-014`, `CMP-029`, `ADR-047`, `INV-01`, `INV-02`, `INV-20`).
//!
//! Intentionally avoids `gap-s1` and `adapter-*` dev dependencies so it executes under both
//! `--no-default-features --features embed-minimal` and `--all-features` / `full`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header::CONTENT_TYPE};
use axum::routing::get;
use futures_util::stream;
use gap_core::config::GapConfig;
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::decision::{
    DecideBatchRequest, DecisionAnswerView, DecisionBatchView, DecisionCriterionInput,
    DecisionEvaluationService, DecisionProbabilityView, DecisionQuestionInput,
    DecisionQuestionKind, DecisionStatus,
};
use gap_core::error::{ErrorCode, GapResult};
use gap_core::ids::TenantId;
use gap_core::snapshot::TrustTier;
use gap_core::traits::BoxFuture;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, DescribeResponse, Limits,
    OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse, RowSetChunk,
    SideEffectHint, query_response,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::{
    A2aArtifact, A2aMessage, A2aPart, A2aRole, A2aTask, A2aTaskState, A2aTaskStatus,
    A2aTextAgentHandler, EmbeddedGatewayBuilder, InboundSendRequest,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

const EMBED_KEY: &str = "gap_embed_mesh_v2_key_01";

fn permissive_policy() -> &'static str {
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

fn minimal_config(raw_key: &str) -> GapConfig {
    let key_hash = hex_encode(&blake3_hash(raw_key.as_bytes()));
    let toml = format!(
        r#"
profile = "dev"

[auth]
allow_anonymous = false

[federation]
node_id = "embed-node-v2"
max_hops = 4

[[api_keys]]
id = "embed-client"
key_hash = "{key_hash}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:schema"]
"#
    );
    GapConfig::from_toml_str(&toml).expect("valid GapConfig")
}

fn make_ctx(snap: Arc<gap_core::snapshot::Snapshot>) -> RequestContext {
    let tenant = TenantId::default_tenant();
    RequestContext::try_new(
        uuid::Uuid::now_v7(),
        tenant.clone(),
        Principal::new("embed-user", PrincipalKind::Agent, tenant),
        Instant::now() + Duration::from_secs(30),
        Budget::new(10_000),
        TraceCtx::generate_root(true),
        0,
        None,
        snap,
    )
    .expect("RequestContext")
}

fn build_simple_connector(
    connector_id: &str,
    op_name: &str,
    return_rows: Vec<Map<String, Value>>,
    spec_byte: &str,
) -> MockConnector {
    let sdl = format!(
        "type Item_{op_name} {{ id: ID! label: String! }}\ntype Query {{ {op_name}: [Item_{op_name}!]! @cost(weight: 1) }}"
    );
    let desc = ConnectorDescription {
        connector_id: connector_id.to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: spec_byte.repeat(32),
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
        schema_sdl: sdl,
        operations: vec![OperationDescriptor {
            name: op_name.to_owned(),
            kind: OpKind::Query as i32,
            description: format!("Fetch {op_name}"),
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
        .on_query(move |_, _| {
            let rows = return_rows.iter().map(json_map_to_prost_struct).collect();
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

fn build_bad_sdl_connector(connector_id: &str) -> MockConnector {
    let desc = ConnectorDescription {
        connector_id: connector_id.to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Mcp as i32,
        spec_hash: "99".repeat(32),
        capabilities: Some(ProtoCapabilities::default()),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 16,
            max_page_size: 50,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: "this is not valid graphql sdl {{{".to_owned(),
        operations: vec![],
        meta: None,
        auth: None,
    };
    MockConnector::new().on_describe(move |_, _| {
        Ok(DescribeResponse {
            description: Some(desc.clone()),
            ..DescribeResponse::default()
        })
    })
}

#[derive(Debug)]
struct StubDecisionService;

impl DecisionEvaluationService for StubDecisionService {
    fn evaluate_decisions<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        req: DecideBatchRequest,
    ) -> BoxFuture<'a, GapResult<DecisionBatchView>> {
        Box::pin(async move {
            let answers = req
                .questions
                .into_iter()
                .map(|q| DecisionAnswerView {
                    key: q.key,
                    kind: q.kind,
                    choice: (q.kind == DecisionQuestionKind::Choice).then(|| {
                        q.criteria
                            .first()
                            .map_or_else(String::new, |c| c.key.clone())
                    }),
                    score: (q.kind == DecisionQuestionKind::Score).then_some(4.5),
                    noul: (q.kind == DecisionQuestionKind::Noul).then_some(0.92),
                    yes: (q.kind == DecisionQuestionKind::Noul).then_some(true),
                    confidence: 0.92,
                    probabilities: vec![DecisionProbabilityView {
                        key: "yes".to_owned(),
                        probability: 0.92,
                    }],
                })
                .collect();
            Ok(DecisionBatchView {
                status: DecisionStatus::Completed,
                model: "stub-s1".to_owned(),
                router: "s1:stub-s1".to_owned(),
                input_tokens: 12,
                output_tokens: 0,
                answers,
                warning: None,
            })
        })
    }
}

#[derive(Debug)]
struct StubTextAgent {
    calls: Arc<AtomicUsize>,
}

impl A2aTextAgentHandler for StubTextAgent {
    fn handle_text_message<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        intent: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
            if !intent.contains("agent") {
                return Ok(None);
            }
            let (state, text) = if intent.contains("clarify") {
                (
                    A2aTaskState::InputRequired,
                    format!("clarify intent #{n}: {intent}"),
                )
            } else {
                (
                    A2aTaskState::Completed,
                    format!("agent reply #{n}: {intent}"),
                )
            };
            let task_id = format!("custom-agent-{n}");
            let cid = req
                .message
                .context_id
                .clone()
                .unwrap_or_else(|| format!("ctx-{task_id}"));
            Ok(Some(A2aTask {
                id: task_id.clone(),
                context_id: cid.clone(),
                status: A2aTaskStatus {
                    state,
                    message: Some(A2aMessage {
                        message_id: format!("msg-out-{n}"),
                        context_id: Some(cid),
                        task_id: Some(task_id),
                        role: A2aRole::Agent,
                        parts: vec![A2aPart::Text {
                            text: text.clone(),
                            metadata: BTreeMap::new(),
                        }],
                        metadata: BTreeMap::new(),
                        extensions: Vec::new(),
                        reference_task_ids: Vec::new(),
                    }),
                    timestamp: None,
                },
                artifacts: vec![A2aArtifact {
                    artifact_id: format!("art-{n}"),
                    name: Some("agent-result".to_owned()),
                    description: None,
                    parts: vec![A2aPart::Text {
                        text,
                        metadata: BTreeMap::new(),
                    }],
                    metadata: BTreeMap::new(),
                    extensions: Vec::new(),
                }],
                history: Vec::new(),
                metadata: BTreeMap::new(),
            }))
        })
    }
}

// spec: FED-014, INV-01, INV-02
#[tokio::test]
async fn fed_014_routes_explicit_direct_execute_decide_and_dynamic_registration_with_rollback() {
    let dir = TempDir::new().unwrap();
    let catalog_rows = vec![
        json!({ "id": "c-1", "label": "Catalog V1" })
            .as_object()
            .unwrap()
            .clone(),
    ];
    let notes_rows = vec![
        json!({ "id": "n-1", "label": "Dynamic Note" })
            .as_object()
            .unwrap()
            .clone(),
    ];

    let gw = EmbeddedGatewayBuilder::from_config(minimal_config(EMBED_KEY))
        .with_base_dir(dir.path())
        .with_sqlite_path(dir.path().join("state/embed.db"))
        .with_branch(
            "catalog",
            TrustTier::T1,
            build_simple_connector("catalog", "catalog_items", catalog_rows.clone(), "11"),
        )
        .unwrap()
        .with_decision_service(Arc::new(StubDecisionService))
        .with_cedar_policy(permissive_policy())
        .unwrap()
        .build()
        .await
        .unwrap();

    // 1) Direct execute + direct decide without HTTP hop (`FED-014`, `GQL-025`).
    let gen1_snap = gw.assembled().snapshot_handle.pin();
    let gen1_num = gen1_snap.generation;
    let direct_res = gw
        .execute(
            make_ctx(Arc::clone(&gen1_snap)),
            "{ catalog_items { id label } }",
            Value::Null,
            None,
        )
        .await;
    assert!(direct_res.errors.is_empty(), "{:?}", direct_res.errors);
    assert_eq!(
        direct_res.data.as_ref().unwrap()["catalog_items"][0]["label"],
        "Catalog V1"
    );

    let decide_view = gw
        .decide(
            &make_ctx(Arc::clone(&gen1_snap)),
            DecideBatchRequest {
                state_jcs: r#"{"ready":true}"#.to_owned(),
                questions: vec![DecisionQuestionInput {
                    key: "q1".to_owned(),
                    kind: DecisionQuestionKind::Choice,
                    instructions: "Pick route".to_owned(),
                    criteria: vec![
                        DecisionCriterionInput {
                            key: "fast".to_owned(),
                            description: "Fast path".to_owned(),
                        },
                        DecisionCriterionInput {
                            key: "slow".to_owned(),
                            description: "Slow path".to_owned(),
                        },
                    ],
                }],
            },
        )
        .await
        .expect("direct decide");
    assert_eq!(decide_view.output_tokens, 0);
    assert_eq!(decide_view.answers[0].choice.as_deref(), Some("fast"));

    // 2) Hot `register_branch("notes")` increments generation while old pinned snapshot stays isolated (`INV-01`).
    let gen2_num = gw
        .register_branch(
            "notes",
            build_simple_connector("notes", "notes_items", notes_rows, "22"),
            TrustTier::T1,
        )
        .await
        .expect("hot register_branch");
    assert!(gen2_num > gen1_num);

    // Request pinning gen1 still cannot resolve `notes_items`.
    let stale_snap_res = gw
        .execute(
            make_ctx(gen1_snap),
            "{ notes_items { id } }",
            Value::Null,
            None,
        )
        .await;
    assert!(
        !stale_snap_res.errors.is_empty(),
        "pinned gen1 snapshot must remain immutable (INV-01)"
    );

    // Fresh snapshot executes the newly registered branch cleanly.
    let gen2_snap = gw.assembled().snapshot_handle.pin();
    let live_res = gw
        .execute(
            make_ctx(gen2_snap),
            "{ notes_items { id label } }",
            Value::Null,
            None,
        )
        .await;
    assert!(live_res.errors.is_empty(), "{:?}", live_res.errors);
    assert_eq!(
        live_res.data.as_ref().unwrap()["notes_items"][0]["label"],
        "Dynamic Note"
    );

    // 3) Invalid branch registration fails cleanly and rolls back without corrupting active snapshot.
    let bad_err = gw
        .register_branch(
            "broken_branch",
            build_bad_sdl_connector("broken_branch"),
            TrustTier::T1,
        )
        .await
        .expect_err("broken SDL must fail registration");
    let _ = bad_err;
    assert_eq!(gw.assembled().snapshot_handle.generation(), gen2_num);

    // 4) Hot `unregister_branch("notes")` bumps generation and keeps `catalog` intact.
    let gen3_num = gw
        .unregister_branch("notes")
        .await
        .expect("hot unregister_branch");
    assert!(gen3_num > gen2_num);
    let after_unreg = gw
        .execute(
            make_ctx(gw.assembled().snapshot_handle.pin()),
            "{ catalog_items { id } }",
            Value::Null,
            None,
        )
        .await;
    assert!(after_unreg.errors.is_empty(), "{:?}", after_unreg.errors);

    // 5) `into_routes_explicit` allows host `.route` & `.fallback` while keeping `/graphql` live.
    let host_router = Router::new()
        .route("/host/ping", get(|| async { "pong" }))
        .merge(gw.into_routes_explicit())
        .fallback(|| async { (StatusCode::OK, "spa-index") });

    let spa_resp = host_router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/dashboard/app")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    let spa_bytes = to_bytes(spa_resp.into_body(), 65_536).await.unwrap();
    assert_eq!(&spa_bytes[..], b"spa-index");

    let gql_resp = host_router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/graphql")
                .header(CONTENT_TYPE, "application/json")
                .header("authorization", format!("Bearer {EMBED_KEY}"))
                .body(Body::from(r#"{"query":"{ catalog_items { id label } }"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gql_resp.status(), StatusCode::OK);
    let gql_bytes = to_bytes(gql_resp.into_body(), 65_536).await.unwrap();
    let gql_json: Value = serde_json::from_slice(&gql_bytes).unwrap();
    assert_eq!(gql_json["data"]["catalog_items"][0]["id"], "c-1");
}

// spec: CMP-029, CMP-021, INV-20
#[tokio::test]
async fn cmp_029_embedded_gateway_dual_mode_a2a_text_agent_vs_gapql() {
    let dir = TempDir::new().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let catalog_rows = vec![
        json!({ "id": "c-1", "label": "Track A" })
            .as_object()
            .unwrap()
            .clone(),
    ];

    let gw = EmbeddedGatewayBuilder::from_config(minimal_config(EMBED_KEY))
        .with_base_dir(dir.path())
        .with_sqlite_path(dir.path().join("state/a2a-dual.db"))
        .with_branch(
            "catalog",
            TrustTier::T1,
            build_simple_connector("catalog", "catalog_items", catalog_rows, "33"),
        )
        .unwrap()
        .with_a2a_text_agent(Arc::new(StubTextAgent {
            calls: Arc::clone(&calls),
        }))
        .with_cedar_policy(permissive_policy())
        .unwrap()
        .build()
        .await
        .unwrap();

    let app = gw.into_routes_explicit();

    // 1) `{ text }` matching agent hook runs handler, stamps INV-20 trace, and records task.
    let agent_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-agent-1",
                "role": "ROLE_USER",
                "parts": [{ "text": "agent clarify next step" }]
            }
        }
    });
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/a2a")
                .header(CONTENT_TYPE, "application/json")
                .header("a2a-version", "1.0")
                .header("authorization", format!("Bearer {EMBED_KEY}"))
                .body(Body::from(agent_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let v1: Value =
        serde_json::from_slice(&to_bytes(resp1.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(v1["result"]["task"]["id"], "custom-agent-1");
    assert_eq!(
        v1["result"]["task"]["status"]["state"],
        "TASK_STATE_INPUT_REQUIRED"
    );
    assert!(
        v1["result"]["task"]["metadata"]["https://gap-protocol.org/ext/trace/v1"].is_object(),
        "expected INV-20 trace extension on agent task: {v1}"
    );

    // Resuming the recorded INPUT_REQUIRED task via message.taskId succeeds cleanly.
    let resume_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-resume-1",
                "taskId": "custom-agent-1",
                "role": "ROLE_USER",
                "parts": [{ "text": "confirmed" }]
            }
        }
    });
    let resp_resume = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/a2a")
                .header(CONTENT_TYPE, "application/json")
                .header("a2a-version", "1.0")
                .header("authorization", format!("Bearer {EMBED_KEY}"))
                .body(Body::from(resume_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_resume.status(), StatusCode::OK);
    let v_resume: Value =
        serde_json::from_slice(&to_bytes(resp_resume.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(
        v_resume["result"]["task"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );

    // 2) `{ text }` returning Ok(None) falls back to deterministic `gap.resolve` (`CMP-021`).
    let resolve_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-resolve-2",
                "role": "ROLE_USER",
                "parts": [{ "text": "find catalog items" }]
            }
        }
    });
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/a2a")
                .header(CONTENT_TYPE, "application/json")
                .header("a2a-version", "1.0")
                .header("authorization", format!("Bearer {EMBED_KEY}"))
                .body(Body::from(resolve_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let v2: Value =
        serde_json::from_slice(&to_bytes(resp2.into_body(), 65_536).await.unwrap()).unwrap();
    assert!(
        v2["result"]["task"]["id"]
            .as_str()
            .is_some_and(|s| s.starts_with("a2a-resolve-")),
        "expected deterministic fallback: {v2}"
    );
    assert_eq!(calls.load(Ordering::Acquire), 2);

    // 3) `{ data: { gapql } }` bypasses the text agent hook and runs deterministically via TaskEngine.
    let gapql_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-gapql-3",
                "role": "ROLE_USER",
                "parts": [{ "data": { "gapql": "{ catalog_items { id label } }" } }]
            }
        }
    });
    let resp3 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/a2a")
                .header(CONTENT_TYPE, "application/json")
                .header("a2a-version", "1.0")
                .header("authorization", format!("Bearer {EMBED_KEY}"))
                .body(Body::from(gapql_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    let v3: Value =
        serde_json::from_slice(&to_bytes(resp3.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(
        v3["result"]["task"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );
    let serialized = v3["result"]["task"].to_string();
    assert!(
        serialized.contains("Track A"),
        "expected TaskEngine result in {v3}"
    );
    assert_eq!(
        calls.load(Ordering::Acquire),
        2,
        "structured gapql must never invoke text agent handler (CMP-029)"
    );
    let _ = ErrorCode::ValidationError;
}
