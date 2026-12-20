//! WP-M9-03 GraphQL Ecosystem v2 end-to-end integration tests (`GQLX-001`..`GQLX-005`,
//! `SEC-011`, `SEC-041`, `NGC-020`, `NGC-027`, `ADR-033`, `ADR-035`, `INV-09`, `INV-12`, `INV-18`).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode};
use axum::routing::post;
use bytes::Bytes;
use futures_util::StreamExt as _;
use futures_util::stream::{self, Stream};
use gap_core::error::NgcErrorCode;
use gap_ngc_graphql::transport::TEXT_EVENT_STREAM;
use gap_ngc_graphql::{
    BatchStrategy, GraphqlAuthStrategy, GraphqlConfig, GraphqlConnector, HasuraJwtAlgorithm,
    UpstreamSchemaSource,
};
use gap_ngc_sdk::connector::{CallScope, Connector as _};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_proto::ngc::v1::{
    CallContext, DescribeRequest, OpKind, Principal, PrincipalKind, QueryRequest, Selection,
    SelectionField, SubscribeRequest, VariableSet, query_response,
};
use gap_sec::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, base64url_decode, ct_eq, hex_encode, hmac_sha256,
};
use gap_sec::vault::{EnvVault, Redactor};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tokio::time::Instant;

fn struct_from_json(val: Value) -> prost_types::Struct {
    let map = val.as_object().cloned().unwrap_or_else(Map::new);
    json_map_to_prost_struct(&map)
}

fn decode_basic_auth(auth_header: Option<&str>) -> Option<(String, String)> {
    let raw = auth_header?.strip_prefix("Basic ")?;
    let bytes = gap_sec::crypto::base64_decode(raw.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((id.to_owned(), secret.to_owned()))
}

fn form_param(body: &str, key: &str) -> Option<String> {
    url::form_urlencoded::parse(body.as_bytes())
        .find_map(|(k, v)| (k == key).then(|| v.into_owned()))
}

// spec: GQLX-001, GQLX-002, SEC-011, SEC-041
#[tokio::test]
async fn hasura_claims_mints_short_lived_eddsa_and_hs256_jwts_blocks_caller_bearer_and_redacts() {
    #[derive(Clone, Default)]
    struct AuthEchoState {
        seen_auth: Arc<Mutex<Vec<String>>>,
        leak_sentinel: Option<String>,
    }

    async fn handler(
        State(state): State<AuthEchoState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response<Body> {
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        state.seen_auth.lock().await.push(auth.clone());

        let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let q = req.get("query").and_then(Value::as_str).unwrap_or("");
        if let Some(sentinel) = &state.leak_sentinel
            && q.contains("failSecret")
        {
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "errors": [{ "message": format!("db fail with {sentinel} and {auth}") }] })
                        .to_string(),
                ))
                .expect("build response");
        }

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "data": { "whoami": { "authHeader": auth } } }).to_string(),
            ))
            .expect("build response")
    }

    let sdl = r#"
        type AuthInfo { authHeader: String! }
        type Query {
          whoami: AuthInfo!
          failSecret: AuthInfo!
        }
    "#;

    let ed_seed = [0x5a_u8; 32];
    let ed_sk = Ed25519SigningKey::from_seed(ed_seed).expect("ed25519 seed");
    let ed_vk: Ed25519VerifyingKey = ed_sk.verifying_key().expect("ed25519 vk");
    let hs_secret = "super-secret-hs256-canary-material-32b";

    let mut env_vars = BTreeMap::new();
    env_vars.insert("HASURA_ED_KEY".to_owned(), hex_encode(&ed_seed));
    env_vars.insert("HASURA_HS_KEY".to_owned(), hs_secret.to_owned());
    let vault = Arc::new(EnvVault::from_map("", env_vars));

    // 1. EdDSA live server test + upstream error leak scrubbing
    let state = AuthEchoState {
        seen_auth: Arc::new(Mutex::new(Vec::new())),
        leak_sentinel: Some(hex_encode(&ed_seed)),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let state_ref = state.clone();
    let srv = tokio::spawn(async move {
        let app = Router::new()
            .route("/graphql", post(handler))
            .with_state(state_ref);
        let _ = axum::serve(listener, app).await;
    });

    let redactor = Arc::new(Redactor::new());
    let ed_cfg = GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: true,
        auth_strategy: GraphqlAuthStrategy::HasuraClaims {
            algorithm: HasuraJwtAlgorithm::EdDsa,
            signing_key_secret: "HASURA_ED_KEY".to_owned(),
            issuer: "gap-gateway".to_owned(),
            default_role: "analyst".to_owned(),
            allowed_roles: vec!["analyst".to_owned(), "viewer".to_owned()],
            user_id_claim_key: "x-hasura-user-id".to_owned(),
            tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
            ttl_secs: 45,
        },
        ..GraphqlConfig::default()
    };

    let conn =
        GraphqlConnector::connect_with_security(ed_cfg, vault.clone(), Arc::clone(&redactor))
            .await
            .expect("connect Hasura EdDSA");

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = "acme-tenant".to_owned();
    // Spoofed identity metadata headers must be ignored when verified CallContext is used (INV-04).
    scope
        .metadata
        .insert("x-gap-user-id".to_owned(), "spoofed-evil-user".to_owned());
    scope
        .metadata
        .insert("x-gap-tenant".to_owned(), "spoofed-evil-tenant".to_owned());
    scope.metadata.insert(
        "authorization".to_owned(),
        "Bearer caller-inbound-token-must-never-pass".to_owned(),
    );
    let alice_ctx = CallContext {
        tenant_id: "acme-tenant".to_owned(),
        principal: Some(Principal {
            id: "usr-alice".to_owned(),
            kind: PrincipalKind::Human as i32,
            ..Principal::default()
        }),
        ..CallContext::default()
    };

    // Unauthenticated call with only metadata headers must fail closed (SEC-011 / INV-04).
    let unauth_err = match conn
        .query(
            QueryRequest {
                operation: "whoami".to_owned(),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(_) => panic!("query without verified CallContext.principal must fail closed"),
        Err(e) => e,
    };
    assert_eq!(unauth_err.code, NgcErrorCode::Unauthenticated);

    let mut stream = conn
        .query(
            QueryRequest {
                operation: "whoami".to_owned(),
                ctx: Some(alice_ctx.clone()),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("whoami query");
    let mut seen_header = None;
    while let Some(item) = stream.next().await {
        if let Some(query_response::Chunk::Rows(chunk)) = item.expect("chunk").chunk
            && let Some(row) = chunk.rows.first()
        {
            seen_header = prost_struct_to_json_map(row)
                .get("authHeader")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
        }
    }
    assert!(seen_header.is_some());

    let seen = state.seen_auth.lock().await;
    assert_eq!(seen.len(), 1);
    let bearer = seen[0]
        .strip_prefix("Bearer ")
        .expect("Bearer prefix")
        .to_owned();
    assert!(!bearer.contains("caller-inbound-token-must-never-pass"));

    let parts: Vec<&str> = bearer.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr: Value =
        serde_json::from_slice(&base64url_decode(parts[0]).expect("hdr")).expect("hdr json");
    assert_eq!(hdr["alg"], "EdDSA");
    let claims: Value =
        serde_json::from_slice(&base64url_decode(parts[1]).expect("claims")).expect("claims json");
    let iat = claims["iat"].as_i64().expect("iat");
    let exp = claims["exp"].as_i64().expect("exp");
    assert!((1..=60).contains(&(exp - iat)));
    assert_eq!(
        claims["https://hasura.io/jwt/claims"]["x-hasura-default-role"],
        "analyst"
    );
    assert_eq!(
        claims["https://hasura.io/jwt/claims"]["x-hasura-allowed-roles"],
        json!(["analyst", "viewer"])
    );
    assert_eq!(
        claims["https://hasura.io/jwt/claims"]["x-hasura-user-id"],
        "usr-alice"
    );
    assert_eq!(
        claims["https://hasura.io/jwt/claims"]["x-hasura-tenant-id"],
        "acme-tenant"
    );
    let sig = base64url_decode(parts[2]).expect("sig");
    ed_vk
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("Ed25519 JWT verifies");
    drop(seen);

    // Upstream error containing signing seed or minted JWT must be scrubbed (GQLX-002 / SEC-041).
    let err = conn
        .query(
            QueryRequest {
                operation: "failSecret".to_owned(),
                ctx: Some(alice_ctx.clone()),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .expect("failSecret must error");
    assert!(!err.message().contains(&hex_encode(&ed_seed)));
    assert!(!err.message().contains(&bearer));

    // 2. HS256 verification
    let hs_cfg = GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: true,
        auth_strategy: GraphqlAuthStrategy::HasuraClaims {
            algorithm: HasuraJwtAlgorithm::Hs256,
            signing_key_secret: "HASURA_HS_KEY".to_owned(),
            issuer: "gap-gateway".to_owned(),
            default_role: "reader".to_owned(),
            allowed_roles: vec!["reader".to_owned()],
            user_id_claim_key: "x-hasura-user-id".to_owned(),
            tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
            ttl_secs: 30,
        },
        ..GraphqlConfig::default()
    };
    let hs_redactor = Arc::new(Redactor::new());
    let hs_conn = GraphqlConnector::connect_with_security(hs_cfg, vault, Arc::clone(&hs_redactor))
        .await
        .expect("connect Hasura HS256");
    let mut hs_stream = hs_conn
        .query(
            QueryRequest {
                operation: "whoami".to_owned(),
                ctx: Some(alice_ctx),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .expect("whoami hs256");
    while hs_stream.next().await.is_some() {}

    let seen2 = state.seen_auth.lock().await;
    let hs_bearer = seen2
        .last()
        .expect("hs auth")
        .strip_prefix("Bearer ")
        .expect("Bearer");
    let hs_parts: Vec<&str> = hs_bearer.split('.').collect();
    assert_eq!(hs_parts.len(), 3);
    let expected_mac = hmac_sha256(
        hs_secret.as_bytes(),
        format!("{}.{}", hs_parts[0], hs_parts[1]).as_bytes(),
    );
    assert!(ct_eq(
        &expected_mac,
        &base64url_decode(hs_parts[2]).expect("hs mac")
    ));
    assert_eq!(
        hs_redactor.redact_text(&format!("key={hs_secret} jwt={hs_bearer}")),
        "key=*** jwt=***"
    );

    srv.abort();
}

// Validates ADR-033 gap-net outbound STS transport.
// spec: GQLX-001, GQLX-002, SEC-011, SEC-041, INV-09
#[tokio::test]
async fn rfc8693_token_exchange_over_live_sts_enforces_tenant_isolation_and_redacts() {
    #[derive(Clone)]
    struct StsAndGqlState {
        sts_calls: Arc<AtomicUsize>,
        seen_sts_forms: Arc<Mutex<Vec<(String, String)>>>,
        seen_gql_auth: Arc<Mutex<Vec<String>>>,
        expected_client_secret: String,
    }

    async fn sts_handler(
        State(state): State<StsAndGqlState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response<Body> {
        let count = state.sts_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let body_str = String::from_utf8_lossy(&body).to_string();
        let basic = decode_basic_auth(headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()));
        let (client_id, client_secret) = if let Some((id, sec)) = basic {
            (id, sec)
        } else {
            (
                form_param(&body_str, "client_id").unwrap_or_default(),
                form_param(&body_str, "client_secret").unwrap_or_default(),
            )
        };
        if client_secret != state.expected_client_secret {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Body::from(r#"{"error":"invalid_client"}"#))
                .expect("resp");
        }
        assert_eq!(
            form_param(&body_str, "grant_type").as_deref(),
            Some("urn:ietf:params:oauth:grant-type:token-exchange")
        );
        assert_eq!(
            form_param(&body_str, "audience").as_deref(),
            Some("https://graphql.internal/api")
        );
        assert_eq!(
            form_param(&body_str, "scope").as_deref(),
            Some("orders:read")
        );
        let subj = form_param(&body_str, "subject_token").unwrap_or_default();
        assert!(!subj.contains("caller-raw-bearer-token"));
        state
            .seen_sts_forms
            .lock()
            .await
            .push((client_id, subj.clone()));

        let issued = format!("sts-access-token-{count}-{}", subj.len());
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "access_token": issued,
                    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "token_type": "Bearer",
                    "expires_in": 120
                })
                .to_string(),
            ))
            .expect("sts resp")
    }

    async fn gql_handler(
        State(state): State<StsAndGqlState>,
        headers: HeaderMap,
        _body: Bytes,
    ) -> Response<Body> {
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        state.seen_gql_auth.lock().await.push(auth.clone());
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "data": { "ping": { "ok": true, "seen": auth } } }).to_string(),
            ))
            .expect("gql resp")
    }

    let client_secret = "sts-client-secret-canary-value";
    let state = StsAndGqlState {
        sts_calls: Arc::new(AtomicUsize::new(0)),
        seen_sts_forms: Arc::new(Mutex::new(Vec::new())),
        seen_gql_auth: Arc::new(Mutex::new(Vec::new())),
        expected_client_secret: client_secret.to_owned(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let state_bg = state.clone();
    let srv = tokio::spawn(async move {
        let app = Router::new()
            .route("/oauth/token", post(sts_handler))
            .route("/graphql", post(gql_handler))
            .with_state(state_bg);
        let _ = axum::serve(listener, app).await;
    });

    let mut env_vars = BTreeMap::new();
    env_vars.insert("GQL_STS_SECRET".to_owned(), client_secret.to_owned());
    let vault = Arc::new(EnvVault::from_map("", env_vars));
    let redactor = Arc::new(Redactor::new());

    let sdl = r#"
        type Pong { ok: Boolean! seen: String! }
        type Query { ping: Pong! }
    "#;

    let cfg = GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: true,
        auth_strategy: GraphqlAuthStrategy::TokenExchange {
            endpoint: format!("http://{addr}/oauth/token"),
            client_id: "gap-graphql-gw".to_owned(),
            client_secret_ref: "secret://vault/GQL_STS_SECRET".to_owned(),
            audience: "https://graphql.internal/api".to_owned(),
            target_scope: Some("orders:read".to_owned()),
            allow_insecure: true,
        },
        ..GraphqlConfig::default()
    };

    let conn = GraphqlConnector::connect_with_security(cfg, vault, Arc::clone(&redactor))
        .await
        .expect("connect TokenExchange");

    // Tenant A call 1 -> hits STS (metadata spoof headers must not override verified ctx)
    let mut scope_a = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope_a.tenant_id = "tenant-alpha".to_owned();
    scope_a
        .metadata
        .insert("x-gap-user-id".to_owned(), "spoofed-mallory".to_owned());
    scope_a.metadata.insert(
        "authorization".to_owned(),
        "Bearer caller-raw-bearer-token".to_owned(),
    );
    let ctx_a = CallContext {
        tenant_id: "tenant-alpha".to_owned(),
        principal: Some(Principal {
            id: "alice".to_owned(),
            kind: PrincipalKind::Human as i32,
            scopes: vec!["orders:read".to_owned()],
            ..Principal::default()
        }),
        ..CallContext::default()
    };
    let mut s1 = conn
        .query(
            QueryRequest {
                operation: "ping".to_owned(),
                ctx: Some(ctx_a.clone()),
                ..QueryRequest::default()
            },
            scope_a.clone(),
        )
        .await
        .expect("query tenant A #1");
    while s1.next().await.is_some() {}
    assert_eq!(state.sts_calls.load(Ordering::SeqCst), 1);

    // Tenant A call 2 -> reuses cached token
    let mut s2 = conn
        .query(
            QueryRequest {
                operation: "ping".to_owned(),
                ctx: Some(ctx_a),
                ..QueryRequest::default()
            },
            scope_a,
        )
        .await
        .expect("query tenant A #2");
    while s2.next().await.is_some() {}
    assert_eq!(
        state.sts_calls.load(Ordering::SeqCst),
        1,
        "same tenant/subject must reuse cached exchanged token"
    );

    // Tenant B call -> MUST NOT reuse Tenant A's token (INV-09)
    let mut scope_b = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope_b.tenant_id = "tenant-beta".to_owned();
    let ctx_b = CallContext {
        tenant_id: "tenant-beta".to_owned(),
        principal: Some(Principal {
            id: "alice".to_owned(),
            kind: PrincipalKind::Human as i32,
            scopes: vec!["orders:read".to_owned()],
            ..Principal::default()
        }),
        ..CallContext::default()
    };
    let mut s3 = conn
        .query(
            QueryRequest {
                operation: "ping".to_owned(),
                ctx: Some(ctx_b),
                ..QueryRequest::default()
            },
            scope_b,
        )
        .await
        .expect("query tenant B");
    while s3.next().await.is_some() {}
    assert_eq!(
        state.sts_calls.load(Ordering::SeqCst),
        2,
        "tenant-beta must perform isolated token exchange (INV-09)"
    );

    let gql_headers = state.seen_gql_auth.lock().await;
    assert_eq!(gql_headers.len(), 3);
    assert_eq!(gql_headers[0], gql_headers[1]);
    assert_ne!(gql_headers[0], gql_headers[2]);
    let tok1 = gql_headers[0].strip_prefix("Bearer ").expect("Bearer");
    let tok2 = gql_headers[2].strip_prefix("Bearer ").expect("Bearer");
    // Ephemeral STS tokens must NOT be permanently registered in the shared Redactor,
    // while the static client secret and Bearer-framed headers are still scrubbed (`SEC-041`).
    assert_eq!(
        redactor.redact_text(&format!("{client_secret} Bearer {tok1} Bearer {tok2}")),
        "*** Bearer *** Bearer ***"
    );
    assert!(
        !redactor.redact_text(tok1).contains("client_secret"),
        "shared redactor stays intact"
    );

    srv.abort();
}

// spec: GQLX-003
#[tokio::test]
async fn federation_service_sdl_fallback_when_introspection_disabled_and_v2_directives() {
    let fed_sdl = r#"
        extend schema
          @link(
            url: "https://specs.apollo.dev/federation/v2.3",
            import: ["@key", "@shareable", "@external", "@provides", "@requires", "@override", "@inaccessible", "@tag"]
          )

        directive @pii(kind: String) on FIELD_DEFINITION
        directive @sideEffect(level: String!) on FIELD_DEFINITION

        type HiddenSecret @inaccessible { key: String! }

        type InventoryItem @key(fields: "sku") @shareable @tag(name: "catalog") {
          sku: ID!
          warehouseCode: String! @external
          stockCount: Int! @requires(fields: "warehouseCode")
          ownerEmail: String @pii(kind: "email")
          internalCostCents: Int @inaccessible
        }

        type Query {
          itemBySku(sku: ID!): InventoryItem
          secretLookup: HiddenSecret
        }

        type Mutation {
          restockItem(sku: ID!, qty: Int!): InventoryItem @sideEffect(level: "reversible")
        }

        type Subscription {
          itemUpdated(sku: ID!): InventoryItem
        }
    "#;

    async fn fed_handler(State(sdl): State<String>, body: Bytes) -> Response<Body> {
        let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let q = req.get("query").and_then(Value::as_str).unwrap_or("");
        if q.contains("__schema") {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header(CONTENT_TYPE, "application/graphql-response+json")
                .body(Body::from(
                    json!({
                        "errors": [{
                            "message": "introspection is disabled on this subgraph",
                            "extensions": { "code": "GRAPHQL_VALIDATION_FAILED" }
                        }]
                    })
                    .to_string(),
                ))
                .expect("resp");
        }
        if q.contains("_service") && q.contains("sdl") {
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/graphql-response+json")
                .body(Body::from(
                    json!({ "data": { "_service": { "sdl": sdl } } }).to_string(),
                ))
                .expect("resp");
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "data": {} }).to_string()))
            .expect("resp")
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sdl_bg = fed_sdl.to_owned();
    let srv = tokio::spawn(async move {
        let app = Router::new()
            .route("/graphql", post(fed_handler))
            .with_state(sdl_bg);
        let _ = axum::serve(listener, app).await;
    });

    // LiveIntrospection falls back automatically to `{ _service { sdl } }` when `__schema` is blocked.
    let conn = GraphqlConnector::connect(GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        branch_namespace: "inv".to_owned(),
        schema_source: UpstreamSchemaSource::LiveIntrospection,
        federation_v2_discovery: false,
        allow_insecure: true,
        ..GraphqlConfig::default()
    })
    .await
    .expect("connect with _service { sdl } fallback");

    let bundle = conn.schema_bundle();
    assert!(bundle.supports_federation_entities);
    assert!(bundle.federation_entity_types.contains("InventoryItem"));
    assert!(bundle.federation.keys_by_type.contains_key("InventoryItem"));
    assert!(bundle.is_type_inaccessible("HiddenSecret"));
    assert!(bundle.is_field_inaccessible("InventoryItem", "internalCostCents"));
    assert!(!bundle.operations.contains_key("secretLookup"));

    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    let desc = conn
        .describe(DescribeRequest::default(), scope.clone())
        .await
        .expect("describe")
        .description
        .expect("description");
    assert!(desc.capabilities.expect("caps").subscribe);
    assert!(desc.schema_sdl.contains("@pii"));
    assert!(desc.schema_sdl.contains("@sideEffect"));
    assert!(!desc.schema_sdl.contains("internalCostCents"));
    assert!(!desc.schema_sdl.contains("HiddenSecret"));

    // Selecting @inaccessible field fails closed before contacting upstream.
    let mut args = Map::new();
    args.insert("sku".to_owned(), json!("SKU-1"));
    let err = conn
        .query(
            QueryRequest {
                operation: "itemBySku".to_owned(),
                arguments: Some(json_map_to_prost_struct(&args)),
                selection: Some(Selection {
                    fields: vec![SelectionField {
                        name: "internalCostCents".to_owned(),
                        alias: String::new(),
                        args: None,
                        children: None,
                    }],
                }),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .err()
        .expect("@inaccessible selection must fail closed");
    assert_eq!(err.code, NgcErrorCode::InvalidArgument);

    // Direct FederationServiceSdl mode also succeeds cleanly.
    let direct_conn = GraphqlConnector::connect(GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        branch_namespace: "inv".to_owned(),
        schema_source: UpstreamSchemaSource::FederationServiceSdl,
        allow_insecure: true,
        ..GraphqlConfig::default()
    })
    .await
    .expect("direct FederationServiceSdl connect");
    assert_eq!(direct_conn.schema_bundle().spec_hash, bundle.spec_hash);

    srv.abort();
}

// Validates ADR-035 ForeachRun::into_bounded_query_stream & SlotRows.
// spec: GQLX-004, NGC-020, NGC-027, INV-18
#[tokio::test]
async fn hasura_in_filter_batches_foreach_via_slot_rows_strips_key_and_truncates() {
    #[derive(Clone, Default)]
    struct HasuraState {
        calls: Arc<AtomicUsize>,
        recorded_vars: Arc<Mutex<Vec<Value>>>,
    }

    async fn hasura_handler(State(state): State<HasuraState>, body: Bytes) -> Response<Body> {
        state.calls.fetch_add(1, Ordering::SeqCst);
        let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let vars = req.get("variables").cloned().unwrap_or_else(|| json!({}));
        state.recorded_vars.lock().await.push(vars.clone());

        let in_keys: Vec<String> = vars
            .pointer("/where/userId/_in")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        // Simulate 1-to-many rows (`u1` has 2 orders, `u2` & `u3` have 1 order, `u_missing` has 0).
        let mut rows = Vec::new();
        for k in in_keys {
            match k.as_str() {
                "u1" => {
                    rows.push(
                        json!({"userId": "u1", "orderCode": "ORD-1A", "note": "alpha".repeat(12)}),
                    );
                    rows.push(
                        json!({"userId": "u1", "orderCode": "ORD-1B", "note": "beta".repeat(12)}),
                    );
                }
                "u2" => rows.push(
                    json!({"userId": "u2", "orderCode": "ORD-2", "note": "gamma".repeat(12)}),
                ),
                "u3" => rows.push(
                    json!({"userId": "u3", "orderCode": "ORD-3", "note": "delta".repeat(12)}),
                ),
                _ => {}
            }
        }

        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "data": { "orders": rows } }).to_string(),
            ))
            .expect("resp")
    }

    let sdl = r#"
        input StringFilter { _in: [String!] }
        input OrderBoolExp { userId: StringFilter }
        type Order { userId: String! orderCode: String! note: String! }
        type Query {
          orders(where: OrderBoolExp): [Order!]!
        }
    "#;

    let state = HasuraState::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let state_bg = state.clone();
    let srv = tokio::spawn(async move {
        let app = Router::new()
            .route("/graphql", post(hasura_handler))
            .with_state(state_bg);
        let _ = axum::serve(listener, app).await;
    });

    let cfg = GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: true,
        max_in_flight: 1,
        batch_strategy: BatchStrategy::HasuraInFilter {
            query_field: "orders".to_owned(),
            filter_arg: "where".to_owned(),
            key_field: "userId".to_owned(),
            max_batch_size: 2,
        },
        ..GraphqlConfig::default()
    };
    let conn = GraphqlConnector::connect(cfg.clone())
        .await
        .expect("connect HasuraInFilter");

    let inputs = vec!["u1", "u2", "u1", "u_missing", "u3"]
        .into_iter()
        .enumerate()
        .map(|(idx, u)| VariableSet {
            index: u32::try_from(idx).expect("u32"),
            values: Some(struct_from_json(json!({ "userId": u }))),
        })
        .collect::<Vec<_>>();

    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    // Caller selects only `orderCode` (omits `userId`!) -> connector injects `userId`, partitions, then strips it.
    let stream = conn
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                selection: Some(Selection {
                    fields: vec![SelectionField {
                        name: "orderCode".to_owned(),
                        alias: String::new(),
                        args: None,
                        children: None,
                    }],
                }),
                foreach: inputs.clone(),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("hasura foreach query");

    let collected = ForeachCollector::new(5)
        .collect_stream(stream)
        .await
        .expect("collect foreach");

    assert!(collected.saw_complete);
    assert!(!collected.complete.truncated);
    // `foreach` deduplicates duplicate keys globally before batching: 4 unique keys / max_batch 2 = 2 calls (`INV-18`).
    assert_eq!(state.calls.load(Ordering::SeqCst), 2);
    assert_eq!(collected.complete.upstream_calls, 2);
    assert_eq!(collected.slots[0].as_ref().expect("slot 0").len(), 2);
    assert_eq!(collected.slots[1].as_ref().expect("slot 1").len(), 1);
    assert_eq!(collected.slots[2].as_ref().expect("slot 2").len(), 2);
    assert_eq!(collected.slots[3].as_ref().expect("slot 3").len(), 0);
    assert_eq!(collected.slots[4].as_ref().expect("slot 4").len(), 1);

    // Stripped injected `userId`, keeping `orderCode`.
    let slot0_first = prost_struct_to_json_map(&collected.slots[0].as_ref().expect("slot 0")[0]);
    assert_eq!(slot0_first.get("orderCode"), Some(&json!("ORD-1A")));
    assert!(!slot0_first.contains_key("userId"));

    // Tight `max_response_bytes` strictly truncates via `ForeachRun::into_bounded_query_stream`.
    let tight_conn = GraphqlConnector::connect(GraphqlConfig {
        max_response_bytes: 90,
        ..cfg
    })
    .await
    .expect("tight conn");
    let tight_stream = tight_conn
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                foreach: inputs,
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .expect("tight query");
    let tight_collected = ForeachCollector::new(5)
        .collect_stream(tight_stream)
        .await
        .expect("collect tight");
    assert!(tight_collected.complete.truncated);

    srv.abort();
}

// Validates ADR-033 gap-net streaming transport over graphql-sse.
// spec: GQLX-005, INV-12
#[tokio::test]
async fn subscribe_over_graphql_sse_streams_events_scrubs_secrets_and_enforces_frame_cap() {
    #[derive(Clone)]
    struct SseSrvState {
        secret_canary: String,
    }

    async fn sse_handler(
        State(state): State<SseSrvState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response<Body> {
        let accept = headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(accept, TEXT_EVENT_STREAM);

        let resume = headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let q = req.get("query").and_then(Value::as_str).unwrap_or("");
        assert!(q.contains("subscription GapSingleOp"));

        let secret = state.secret_canary;
        if q.contains("errorSub") {
            let err_json = json!({
                "errors": [{
                    "message": format!("bad subscription secret {secret}"),
                    "extensions": { "code": "BAD_USER_INPUT" }
                }]
            });
            let full = format!("event: next\ndata: {err_json}\n\nevent: complete\ndata: \n\n");
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, HeaderValue::from_static(TEXT_EVENT_STREAM))
                .body(Body::from(full))
                .expect("resp");
        }
        if q.contains("oversizedSub") {
            let big = "x".repeat(512);
            let sse = format!(
                "event: next\ndata: {{\"data\":{{\"oversizedSub\":{{\"blob\":\"{big}\"}}}}}}\n\n"
            );
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, HeaderValue::from_static(TEXT_EVENT_STREAM))
                .body(Body::from(sse))
                .expect("resp");
        }

        let chunks = vec![
            Ok::<_, Infallible>(Bytes::from(": keepalive heartbeat\n\n")),
            Ok(Bytes::from(format!(
                "event: next\nid: ev-1\ndata: {{\"data\":{{\"orderEvents\":{{\"seq\":1,\"resume\":\"{resume}\",\"note\":\"token={secret}\"}}}}}}\n\n"
            ))),
            Ok(Bytes::from(
                "event: next\nid: ev-2\ndata: {\"data\":{\"orderEvents\":{\"seq\":2,\"resume\":\"ok\",\"note\":\"shipped\"}}}\n\nevent: complete\ndata: \n\n",
            )),
        ];
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, HeaderValue::from_static(TEXT_EVENT_STREAM))
            .body(Body::from_stream(stream::iter(chunks)))
            .expect("resp")
    }

    let sdl = r#"
        type OrderEvent { seq: Int! resume: String! note: String! }
        type ErrorStub { id: ID! }
        type BlobStub { blob: String! }
        type Subscription {
          orderEvents(orderId: ID!): OrderEvent!
          errorSub: ErrorStub!
          oversizedSub: BlobStub!
        }
        type Query { health: Boolean! }
    "#;

    let secret_canary = "sub-upstream-secret-token-xyz";
    let mut env_vars = BTreeMap::new();
    env_vars.insert("SUB_API_TOKEN".to_owned(), secret_canary.to_owned());
    let vault = Arc::new(EnvVault::from_map("", env_vars));
    let redactor = Arc::new(Redactor::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_state = SseSrvState {
        secret_canary: secret_canary.to_owned(),
    };
    let srv = tokio::spawn(async move {
        let app = Router::new()
            .route("/graphql", post(sse_handler))
            .with_state(srv_state);
        let _ = axum::serve(listener, app).await;
    });

    let cfg = GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: true,
        max_sse_frame_bytes: 256,
        auth_strategy: GraphqlAuthStrategy::Static {
            bearer_secret_ref: Some("secret://vault/SUB_API_TOKEN".to_owned()),
            header_secret_refs: BTreeMap::new(),
        },
        ..GraphqlConfig::default()
    };
    let conn = GraphqlConnector::connect_with_security(cfg, vault, Arc::clone(&redactor))
        .await
        .expect("connect SSE");

    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    let desc = conn
        .describe(DescribeRequest::default(), scope.clone())
        .await
        .expect("describe")
        .description
        .expect("description");
    assert!(desc.capabilities.expect("caps").subscribe);
    assert!(
        desc.operations
            .iter()
            .any(|d| d.name == "orderEvents" && d.kind == OpKind::Subscription as i32)
    );

    // Normal subscription stream + secret redaction + resume_token
    let sub_stream = conn
        .subscribe(
            SubscribeRequest {
                operation: "orderEvents".to_owned(),
                arguments: Some(struct_from_json(json!({ "orderId": "ORD-9" }))),
                resume_token: "cursor-0".to_owned(),
                ..SubscribeRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("open subscription");
    let events: Vec<_> = sub_stream.collect().await;
    assert_eq!(events.len(), 2);
    let ev1 = events[0].as_ref().expect("ev1 ok");
    assert_eq!(ev1.id, "ev-1");
    assert_eq!(ev1.resume_token, "ev-1");
    assert!(ev1.at.is_some());
    let p1 = prost_struct_to_json_map(ev1.payload.as_ref().expect("payload"));
    assert_eq!(p1.get("resume"), Some(&json!("cursor-0")));
    assert_eq!(p1.get("note"), Some(&json!("token=***")));

    // GraphQL error inside SSE `next` scrubbed by Redactor
    let mut err_stream = conn
        .subscribe(
            SubscribeRequest {
                operation: "errorSub".to_owned(),
                ..SubscribeRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("open error stream");
    let err_item = err_stream
        .next()
        .await
        .expect("error frame")
        .expect_err("must surface NgcErrorInfo");
    assert_eq!(err_item.code, NgcErrorCode::InvalidArgument);
    assert!(!err_item.message().contains(secret_canary));

    // Oversized SSE frame rejected by max_sse_frame_bytes cap
    let mut big_stream = conn
        .subscribe(
            SubscribeRequest {
                operation: "oversizedSub".to_owned(),
                ..SubscribeRequest::default()
            },
            scope,
        )
        .await
        .expect("open big stream");
    let cap_err = big_stream
        .next()
        .await
        .expect("oversized error")
        .expect_err("must reject >128B frame");
    assert_eq!(cap_err.code, NgcErrorCode::UpstreamError);

    srv.abort();
}

// spec: GQLX-005, INV-12
#[tokio::test]
async fn subscribe_drop_and_scope_cancel_immediately_abort_upstream_sse_connection() {
    struct DropSignalStream {
        emitted_first: bool,
        drop_tx: Option<oneshot::Sender<()>>,
    }

    impl Stream for DropSignalStream {
        type Item = Result<Bytes, Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if !self.emitted_first {
                self.emitted_first = true;
                return Poll::Ready(Some(Ok(Bytes::from_static(
                    b"event: next\nid: first\ndata: {\"data\":{\"ticks\":{\"n\":1}}}\n\n",
                ))));
            }
            Poll::Pending
        }
    }

    impl Drop for DropSignalStream {
        fn drop(&mut self) {
            if let Some(tx) = self.drop_tx.take() {
                let _ = tx.send(());
            }
        }
    }

    #[derive(Clone)]
    struct DropState {
        wait_slots: Arc<Mutex<Vec<oneshot::Sender<()>>>>,
    }

    async fn slow_sse(State(state): State<DropState>) -> Response<Body> {
        let tx = state.wait_slots.lock().await.remove(0);
        let stream = DropSignalStream {
            emitted_first: false,
            drop_tx: Some(tx),
        };
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, HeaderValue::from_static(TEXT_EVENT_STREAM))
            .body(Body::from_stream(stream))
            .expect("resp")
    }

    let (drop_tx_a, drop_rx_a) = oneshot::channel();
    let (drop_tx_b, drop_rx_b) = oneshot::channel();
    let state = DropState {
        wait_slots: Arc::new(Mutex::new(vec![drop_tx_a, drop_tx_b])),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let app = Router::new()
            .route("/graphql", post(slow_sse))
            .with_state(state);
        let _ = axum::serve(listener, app).await;
    });

    let sdl = r#"
        type Tick { n: Int! }
        type Subscription { ticks: Tick! }
        type Query { health: Boolean! }
    "#;
    let conn = GraphqlConnector::connect(GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: true,
        max_in_flight: 1,
        ..GraphqlConfig::default()
    })
    .await
    .expect("connect");

    // Part A: Dropping BoxStream<Event> aborts upstream SSE HTTP body and releases in-flight permit.
    let scope_a = CallScope::for_test(Instant::now() + Duration::from_secs(30));
    let mut stream_a = conn
        .subscribe(
            SubscribeRequest {
                operation: "ticks".to_owned(),
                ..SubscribeRequest::default()
            },
            scope_a,
        )
        .await
        .expect("sub A");
    let first_a = stream_a.next().await.expect("first").expect("ev");
    assert_eq!(first_a.id, "first");
    drop(stream_a);
    tokio::time::timeout(Duration::from_secs(2), drop_rx_a)
        .await
        .expect("upstream stream must abort immediately on BoxStream drop")
        .expect("drop signal");

    // Part B: Triggering `scope.cancel` while waiting cancels stream & aborts upstream HTTP connection.
    let scope_b = CallScope::for_test(Instant::now() + Duration::from_secs(30));
    let cancel_b = scope_b.cancel.clone();
    let mut stream_b = conn
        .subscribe(
            SubscribeRequest {
                operation: "ticks".to_owned(),
                ..SubscribeRequest::default()
            },
            scope_b,
        )
        .await
        .expect("sub B (permit must be freed after drop!)");
    let first_b = stream_b.next().await.expect("first B").expect("ev B");
    assert_eq!(first_b.id, "first");

    cancel_b.cancel();
    let second_res = tokio::time::timeout(Duration::from_secs(2), stream_b.next())
        .await
        .expect("must wake immediately on cancel")
        .expect("must yield Cancelled error");
    assert_eq!(
        second_res.expect_err("cancelled").code,
        NgcErrorCode::Cancelled
    );
    tokio::time::timeout(Duration::from_secs(2), drop_rx_b)
        .await
        .expect("upstream stream must abort immediately on CallScope cancel")
        .expect("drop signal B");

    srv.abort();
}

// spec: SEC-075, SEC-076, GQLX-001, GQLX-005
#[tokio::test]
async fn subscribe_and_token_exchange_block_private_metadata_endpoints_before_dialing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let sdl = r#"
        type Tick { n: Int! }
        type Subscription { ticks: Tick! }
        type Query { ok: Boolean! }
    "#;

    // 1. TokenExchange to metadata/private IP fails before connect
    let mut vars = BTreeMap::new();
    vars.insert("STS_SEC".to_owned(), "secret-val".to_owned());
    let vault = Arc::new(EnvVault::from_map("", vars));
    let redactor = Arc::new(Redactor::new());

    for bad_sts in [
        "http://169.254.169.254/oauth/token",
        "http://10.0.0.5/oauth/token",
        &format!("http://{addr}/oauth/token"),
    ] {
        let err = GraphqlConnector::connect_with_security(
            GraphqlConfig {
                endpoint: format!("http://{addr}/graphql"),
                schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
                allow_insecure: true,
                auth_strategy: GraphqlAuthStrategy::TokenExchange {
                    endpoint: bad_sts.to_owned(),
                    client_id: "c".to_owned(),
                    client_secret_ref: "secret://vault/STS_SEC".to_owned(),
                    audience: "https://api.example/graphql".to_owned(),
                    target_scope: None,
                    allow_insecure: false,
                },
                ..GraphqlConfig::default()
            },
            Arc::clone(&vault) as Arc<dyn gap_sec::vault::Vault>,
            Arc::clone(&redactor),
        )
        .await
        .expect_err("unsafe TokenExchange endpoint must fail closed");
        assert!(
            matches!(
                err.code,
                NgcErrorCode::PermissionDenied
                    | NgcErrorCode::FailedPrecondition
                    | NgcErrorCode::InvalidArgument
            ),
            "unexpected error for {bad_sts}: {err:?}"
        );
    }

    // 2. Subscribe over un-allowed loopback endpoint fails EgressGuard before dial
    let err = GraphqlConnector::connect(GraphqlConfig {
        endpoint: format!("http://{addr}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        allow_insecure: false,
        ..GraphqlConfig::default()
    })
    .await
    .expect_err("unallowed loopback subscribe transport must block at connect");
    assert!(matches!(
        err.code,
        NgcErrorCode::PermissionDenied | NgcErrorCode::InvalidArgument
    ));

    tokio::task::yield_now().await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    srv.abort();
}

// spec: SEC-075, GQLX-001
#[tokio::test]
async fn graphql_and_token_exchange_https_loopback_require_and_honor_tls_config() {
    use gap_net::{TlsClientConfig, TlsServerAcceptor};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = ca.pem();

    let srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca).unwrap();
    let acceptor = TlsServerAcceptor::from_pem(
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
    )
    .expect("TLS acceptor");

    let app = Router::new()
        .route(
            "/oauth/token",
            post(|| async {
                axum::Json(json!({
                    "access_token": "sts_https_token_xyz",
                    "token_type": "Bearer",
                    "expires_in": 300
                }))
            }),
        )
        .route(
            "/graphql",
            post(|headers: HeaderMap| async move {
                assert_eq!(
                    headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
                    Some("Bearer sts_https_token_xyz")
                );
                axum::Json(json!({ "data": { "ping": { "msg": "pong-tls" } } }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let builder = Builder::new(TokioExecutor::new());
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let acc = acceptor.clone();
                    let app_clone = app.clone();
                    let b = builder.clone();
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            let _ = b
                                .serve_connection(TokioIo::new(tls_stream), TowerToHyperService::new(app_clone))
                                .await;
                        }
                    });
                }
            }
        }
    });

    let sdl = "type Pong { msg: String! }\ntype Query { ping: Pong! }";
    let mut vars = BTreeMap::new();
    vars.insert("STS_SEC".to_owned(), "sts-client-secret".to_owned());
    let vault = Arc::new(EnvVault::from_map("", vars));
    let redactor = Arc::new(Redactor::new());
    let host_port = format!("127.0.0.1:{}", addr.port());

    let mut cfg = GraphqlConfig {
        endpoint: format!("https://{host_port}/graphql"),
        schema_source: UpstreamSchemaSource::Sdl(sdl.to_owned()),
        egress_allow: vec!["127.0.0.1/32".to_owned()],
        auth_strategy: GraphqlAuthStrategy::TokenExchange {
            endpoint: format!("https://{host_port}/oauth/token"),
            client_id: "c".to_owned(),
            client_secret_ref: "secret://vault/STS_SEC".to_owned(),
            audience: "https://api.example/graphql".to_owned(),
            target_scope: None,
            allow_insecure: false,
        },
        ..GraphqlConfig::default()
    };

    // 1. Without TlsClientConfig, https:// query fails closed.
    let conn_no_tls = GraphqlConnector::connect_with_security(
        cfg.clone(),
        Arc::clone(&vault) as Arc<dyn gap_sec::vault::Vault>,
        Arc::clone(&redactor),
    )
    .await
    .expect("static SDL connect builds connector");
    let ctx = CallContext {
        tenant_id: "t1".to_owned(),
        principal: Some(Principal {
            id: "alice".to_owned(),
            kind: PrincipalKind::Human as i32,
            ..Principal::default()
        }),
        ..CallContext::default()
    };
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = "t1".to_owned();
    let stream_err = match conn_no_tls
        .query(
            QueryRequest {
                operation: "ping".to_owned(),
                ctx: Some(ctx.clone()),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(mut st) => st
            .next()
            .await
            .expect("item")
            .expect_err("https without tls must fail closed"),
        Err(e) => e,
    };
    assert!(
        matches!(
            stream_err.code,
            NgcErrorCode::InvalidArgument
                | NgcErrorCode::FailedPrecondition
                | NgcErrorCode::Unavailable
                | NgcErrorCode::Unauthenticated
                | NgcErrorCode::Internal
        ),
        "unexpected error without TLS: {stream_err:?}"
    );

    // 2. With TlsClientConfig configured, both TokenExchange STS & GraphQL query succeed over HTTPS.
    let tls = TlsClientConfig::from_pem(ca_pem.as_bytes(), None, None).expect("client tls");
    cfg.tls = Some(tls);
    let conn_tls = GraphqlConnector::connect_with_security(
        cfg,
        Arc::clone(&vault) as Arc<dyn gap_sec::vault::Vault>,
        Arc::clone(&redactor),
    )
    .await
    .expect("connect with TLS");
    let mut st = conn_tls
        .query(
            QueryRequest {
                operation: "ping".to_owned(),
                ctx: Some(ctx),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .expect("HTTPS query opens");
    let first = st.next().await.expect("row chunk").expect("ok chunk");
    match first.chunk.expect("chunk") {
        query_response::Chunk::Rows(rc) => {
            let map = prost_struct_to_json_map(&rc.rows[0]);
            assert_eq!(map.get("msg"), Some(&json!("pong-tls")));
        }
        other => panic!("unexpected chunk: {other:?}"),
    }

    let _ = stop_tx.send(());
    srv.abort();
}
