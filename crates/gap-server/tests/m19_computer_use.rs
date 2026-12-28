//! Integration tests for M19 computer-use (`browser`, `computer`) server assembly, default `T2`
//! trust, secret redaction, adapter hygiene, and `ResponseCache` exclusion
//! (`spec/19-computer-use.md`, `CUA-001`..`CUA-014`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use futures_util::StreamExt as _;
use gap_core::config::{BranchSpec, GapConfig};
use gap_core::ids::BranchUid;
use gap_core::snapshot::TrustTier;
use gap_core::traits::BoxFuture;
use gap_ngc_browser::driver::MockBrowserState;
use gap_ngc_browser::{
    AxNode as BrowserAxNode, AxSnapshot as BrowserAxSnapshot, BoundsNorm, BrowserConnector,
    BrowserDriver, BrowserPolicy, MockBrowserDriver, RawScreenshot, WebMcpHints, WebMcpTool,
};
use gap_ngc_computer::{
    ComputerConnector, ComputerConnectorConfig, RawScreenCapture, SandboxedDesktopDriver,
};
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_proto::ngc::v1::{Protocol as ProtoProtocol, QueryRequest, query_response};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::{
    BranchBuildError, BranchFactory, BranchRuntime, DefaultBranchFactory, ServerFile, assemble,
    derive_branch_uid, wrap_connector_with_redactor,
};
use gap_transport::router;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time::{Duration, Instant};
use tower::ServiceExt as _;

// spec: CUA-001, CUA-002, CUA-005, CUA-007, CUA-008, CUA-014
#[tokio::test]
async fn server_assembles_browser_and_computer_branches_as_t2_custom() {
    let cfg = GapConfig::from_toml_str(
        r#"
profile = "dev"

[[branches]]
id = "web"
protocol = "browser"
[branches.browser]
cdp_endpoint = "ws://127.0.0.1:9222/devtools/browser/abc"
allowed_hosts = ["example.com"]

[[branches]]
id = "desk"
protocol = "computer"
[branches.computer]
allowed_apps = ["Notes"]
"#,
    )
    .expect("valid M19 config");
    let dir = TempDir::new().expect("tempdir");
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).expect("server file");
    let factory = DefaultBranchFactory;

    let web_spec = &sf.config().branches[0];
    assert_eq!(web_spec.trust_tier(), TrustTier::T2);
    let web_rt = factory
        .build_branch(&sf, 0, web_spec, derive_branch_uid(&web_spec.id))
        .await
        .expect("browser branch builds lazily without live CDP");
    assert_eq!(web_rt.description.protocol, ProtoProtocol::Custom as i32);
    assert!(
        web_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "browserSnapshotTree")
    );
    assert!(
        web_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "browserTypeSecret")
    );
    assert!(
        web_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "webmcpListTools")
    );

    let desk_spec = &sf.config().branches[1];
    assert_eq!(desk_spec.trust_tier(), TrustTier::T2);
    let desk_rt = factory
        .build_branch(&sf, 1, desk_spec, derive_branch_uid(&desk_spec.id))
        .await
        .expect("computer branch builds in sandboxed mode");
    assert_eq!(desk_rt.description.protocol, ProtoProtocol::Custom as i32);
    assert!(
        desk_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "computerListWindows")
    );
    assert!(
        desk_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "computerTypeSecret")
    );

    // Direct connector construction with redactor preserves zero-secret exposure.
    let cspec = desk_spec.computer.clone().expect("computer spec");
    let _computer = ComputerConnector::new(ComputerConnectorConfig::sandboxed("desk", cspec))
        .expect("computer connector");
    let redactor = sf.secret_redactor();
    assert_eq!(redactor.redact_error_message("ok"), "ok");
}

// spec: CUA-011
#[test]
fn cua_adapters_forbid_unsafe_deny_panics_and_exclude_ml_deps() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for crate_name in ["gap-ngc-browser", "gap-ngc-computer"] {
        let lib_rs =
            std::fs::read_to_string(root.join("adapters").join(crate_name).join("src/lib.rs"))
                .expect("read adapter lib.rs");
        for attr in [
            "#![forbid(unsafe_code)]",
            "clippy::unwrap_used",
            "clippy::expect_used",
            "clippy::panic",
            "clippy::todo",
            "clippy::unimplemented",
        ] {
            assert!(
                lib_rs.contains(attr),
                "{crate_name}/src/lib.rs missing {attr}"
            );
        }
        let cargo_toml =
            std::fs::read_to_string(root.join("adapters").join(crate_name).join("Cargo.toml"))
                .expect("read adapter Cargo.toml");
        for banned in [
            "reqwest",
            "hyper",
            "candle-",
            "ort",
            "fastembed",
            "tokenizers",
            "gap-s1",
            "gap-route",
            "gap-models",
        ] {
            assert!(
                !cargo_toml.contains(banned),
                "{crate_name}/Cargo.toml must not depend on {banned}"
            );
        }
    }
}

fn mock_browser_driver() -> Arc<MockBrowserDriver> {
    Arc::new(MockBrowserDriver::new(MockBrowserState {
        snapshot: BrowserAxSnapshot {
            snapshot_id: "snap-e2e-1".to_owned(),
            url: "https://app.example.com/login".to_owned(),
            title: "Login".to_owned(),
            viewport_width: 1280,
            viewport_height: 720,
            nodes: vec![
                BrowserAxNode {
                    node_id: "n-email".to_owned(),
                    parent_id: None,
                    role: "textbox".to_owned(),
                    name: "Email".to_owned(),
                    value: Some("alice@example.com".to_owned()),
                    description: Some("Work email".to_owned()),
                    input_type: Some("email".to_owned()),
                    autocomplete: Some("email".to_owned()),
                    bounds: BoundsNorm {
                        x: 100,
                        y: 100,
                        width: 300,
                        height: 60,
                    },
                    sensitive: false,
                    interactive: true,
                },
                BrowserAxNode {
                    node_id: "n-pass".to_owned(),
                    parent_id: None,
                    role: "textbox".to_owned(),
                    name: "Password".to_owned(),
                    value: Some("super-secret-password".to_owned()),
                    description: None,
                    input_type: Some("password".to_owned()),
                    autocomplete: Some("current-password".to_owned()),
                    bounds: BoundsNorm {
                        x: 100,
                        y: 200,
                        width: 300,
                        height: 60,
                    },
                    sensitive: true,
                    interactive: true,
                },
            ],
        },
        permissions_policy: None,
        webmcp_tools: vec![WebMcpTool {
            name: "readCart".to_owned(),
            description: "Read current cart".to_owned(),
            input_schema: json!({ "type": "object" }),
            hints: WebMcpHints {
                read_only_hint: true,
                consequential_hint: false,
                destructive_hint: false,
                untrusted_content_hint: true,
            },
        }],
        screenshot: RawScreenshot {
            media_type: "image/png".to_owned(),
            data: b"\x89PNG\r\n\x1a\nm19-browser-e2e".to_vec(),
            width: 1280,
            height: 720,
        },
        nav_history: Vec::new(),
        actions: Vec::new(),
        injected_secrets: BTreeMap::new(),
        webmcp_calls: Vec::new(),
        seq: 1,
    }))
}

async fn post_graphql(
    app: &axum::Router,
    bearer: &str,
    idem_key: Option<&str>,
    query: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"));
    if let Some(k) = idem_key {
        builder = builder.header("Idempotency-Key", k);
    }
    let req = builder
        .body(Body::from(
            serde_json::to_vec(&json!({ "query": query })).expect("serialize graphql request"),
        ))
        .expect("build request");
    let resp = app.clone().oneshot(req).await.expect("oneshot response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body");
    let body: Value = serde_json::from_slice(&bytes).expect("json body");
    (status, body)
}

struct MockCuaBranchFactory {
    computer_driver: Arc<SandboxedDesktopDriver>,
    browser_driver: Arc<MockBrowserDriver>,
}

impl BranchFactory for MockCuaBranchFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let computer_driver = Arc::clone(&self.computer_driver);
        let browser_driver = Arc::clone(&self.browser_driver);
        Box::pin(async move {
            let redactor = Arc::clone(server_file.secret_redactor());
            if let Some(ref cspec) = branch.computer {
                let mut cfg = ComputerConnectorConfig::sandboxed(branch.id.as_str(), cspec.clone());
                cfg.driver = Some(computer_driver);
                cfg.redactor = Arc::clone(&redactor);
                let conn =
                    ComputerConnector::new(cfg).map_err(|e| BranchBuildError::ConnectorInit {
                        branch_id: branch.id.clone(),
                        reason: e.to_string(),
                    })?;
                return wrap_connector_with_redactor(&branch.id, conn, &redactor).await;
            }
            if let Some(ref bspec) = branch.browser {
                let policy =
                    BrowserPolicy::from_spec(bspec.clone()).with_redactor(Arc::clone(&redactor));
                let conn = BrowserConnector::new(branch.id.as_str(), policy, browser_driver);
                return wrap_connector_with_redactor(&branch.id, conn, &redactor).await;
            }
            DefaultBranchFactory
                .build_branch(server_file, 0, branch, derive_branch_uid(&branch.id))
                .await
        })
    }
}

// spec: CUA-001, CUA-002, CUA-005, CUA-007, CUA-013, CUA-014
#[tokio::test]
async fn computer_and_browser_execute_typed_graphql_queries_and_navigate_e2e() {
    let dir = TempDir::new().expect("tempdir");
    let sqlite_path = dir.path().join("state/gap.db");
    let policies_dir = dir.path().join("policies");
    std::fs::create_dir_all(&policies_dir).expect("create policies dir");
    std::fs::write(
        policies_dir.join("schema.cedarschema"),
        gap_sec::authz::DEFAULT_CEDAR_SCHEMA,
    )
    .expect("write cedar schema");
    std::fs::write(
        policies_dir.join("allow.cedar"),
        r#"
permit(
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"Mutate"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
    )
    .expect("write cedar policy");
    let hash_op = hex_encode(&blake3_hash(b"key-cua-op"));
    let toml_str = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "cua-op"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "write", "mutate:all"]

[[branches]]
id = "desk"
protocol = "computer"
[branches.computer]
allowed_apps = ["notes"]
allow_screenshots = true
mask_sensitive_fields = true

[[branches]]
id = "web"
protocol = "browser"
[branches.browser]
cdp_endpoint = "ws://127.0.0.1:9222/devtools/browser/abc"
allowed_hosts = ["app.example.com"]
allow_screenshots = true
mask_sensitive_fields = true
require_approval_for_destructive = false
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let cfg = GapConfig::from_toml_str(&toml_str).expect("valid CUA E2E config");
    let sf = ServerFile::from_config_in_dir(cfg, dir.path().to_path_buf()).expect("server file");

    let computer_driver = Arc::new(SandboxedDesktopDriver::with_fixture_workspace());
    computer_driver.set_screenshot(
        "win-notes-1",
        RawScreenCapture {
            width: 320,
            height: 200,
            mime_type: "image/png".to_owned(),
            data: b"\x89PNG\r\n\x1a\nm19-desk-e2e".to_vec(),
        },
    );
    let browser_driver = mock_browser_driver();

    // Verify BrowserConnector::query emits Chunk::Complete directly.
    let bspec = sf.config().branches[1]
        .browser
        .clone()
        .expect("browser spec");
    let browser_conn = BrowserConnector::new(
        "web",
        BrowserPolicy::from_spec(bspec),
        Arc::clone(&browser_driver) as Arc<dyn BrowserDriver>,
    );
    let mut stream = browser_conn
        .query(
            QueryRequest {
                operation: "browserSnapshotTree".to_owned(),
                ..QueryRequest::default()
            },
            CallScope::for_test(Instant::now() + Duration::from_secs(10)),
        )
        .await
        .expect("browser snapshot stream");
    let mut saw_rows = false;
    let mut saw_complete = false;
    while let Some(item) = stream.next().await {
        match item.expect("stream chunk").chunk {
            Some(query_response::Chunk::Rows(_)) => saw_rows = true,
            Some(query_response::Chunk::Complete(_)) => saw_complete = true,
            _ => {}
        }
    }
    assert!(saw_rows, "BrowserConnector::query must emit Chunk::Rows");
    assert!(
        saw_complete,
        "BrowserConnector::query must emit Chunk::Complete"
    );

    let assembled = assemble(
        &sf,
        &MockCuaBranchFactory {
            computer_driver,
            browser_driver: Arc::clone(&browser_driver),
        },
    )
    .await
    .expect("assemble CUA gateway");
    let app = router(Arc::clone(&assembled.app_state));

    // --- gap-ngc-computer E2E GraphQL queries ---
    let (st, win_body) = post_graphql(
        &app,
        "key-cua-op",
        None,
        "{ computerListWindows { windowId appId title focused } }",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "computerListWindows: {win_body}");
    assert!(
        win_body.get("errors").is_none(),
        "unexpected errors: {win_body}"
    );
    let windows = win_body["data"]["computerListWindows"]
        .as_array()
        .expect("windows array");
    assert!(
        windows.iter().any(|w| w["windowId"] == "win-notes-1"),
        "expected fixture window: {win_body}"
    );

    let (st, nodes_body) = post_graphql(
        &app,
        "key-cua-op",
        None,
        r#"{ computerFindNodes(windowId: "win-notes-1") { nodeId role name value enabled focused isSecure masked } }"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "computerFindNodes: {nodes_body}");
    assert!(
        nodes_body.get("errors").is_none(),
        "unexpected errors: {nodes_body}"
    );
    let nodes_str = nodes_body.to_string();
    assert!(
        !nodes_str.contains("s3cr3t-initial-value"),
        "secure AX field value must be masked: {nodes_str}"
    );

    let (st, snap_body) = post_graphql(
        &app,
        "key-cua-op",
        None,
        r#"{ computerSnapshotTree(windowId: "win-notes-1") }"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "computerSnapshotTree: {snap_body}");
    assert!(
        snap_body.get("errors").is_none(),
        "unexpected errors: {snap_body}"
    );
    assert!(
        snap_body["data"]["computerSnapshotTree"].is_object(),
        "expected JSON object snapshot: {snap_body}"
    );
    assert!(
        !snap_body.to_string().contains("s3cr3t-initial-value"),
        "snapshot must mask secure field: {snap_body}"
    );

    let (st, cap_body) = post_graphql(
        &app,
        "key-cua-op",
        None,
        r#"{ computerCaptureScreen(windowId: "win-notes-1") }"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "computerCaptureScreen: {cap_body}");
    assert!(
        cap_body.get("errors").is_none(),
        "unexpected errors: {cap_body}"
    );
    let cap_data = cap_body["data"]["computerCaptureScreen"]["data"]
        .as_str()
        .expect("capture base64 data field");
    assert!(
        !cap_data.is_empty(),
        "capture data must be non-empty base64"
    );

    // --- gap-ngc-browser E2E GraphQL queries & navigate mutation ---
    let (st, bsnap_body) = post_graphql(
        &app,
        "key-cua-op",
        None,
        "{ browserSnapshotTree(incremental: false) }",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "browserSnapshotTree: {bsnap_body}");
    assert!(
        bsnap_body.get("errors").is_none(),
        "unexpected errors: {bsnap_body}"
    );
    assert!(
        !bsnap_body.to_string().contains("super-secret-password"),
        "browser snapshot must mask password: {bsnap_body}"
    );

    let (st, bquery_body) = post_graphql(
        &app,
        "key-cua-op",
        None,
        r#"{ browserQueryNodes(role: "textbox", interactiveOnly: true) }"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "browserQueryNodes: {bquery_body}");
    assert!(
        bquery_body.get("errors").is_none(),
        "unexpected errors: {bquery_body}"
    );
    assert!(
        !bquery_body.to_string().contains("super-secret-password"),
        "browserQueryNodes must mask password: {bquery_body}"
    );

    let (st, tools_body) = post_graphql(&app, "key-cua-op", None, "{ webmcpListTools }").await;
    assert_eq!(st, StatusCode::OK, "webmcpListTools: {tools_body}");
    assert!(
        tools_body.get("errors").is_none(),
        "unexpected errors: {tools_body}"
    );
    assert!(
        tools_body.to_string().contains("readCart"),
        "expected readCart tool: {tools_body}"
    );

    let (st, nav_req_body) = post_graphql(
        &app,
        "key-cua-op",
        Some("idem-m19-nav-1"),
        r#"mutation { browserNavigate(url: "https://app.example.com/dashboard") }"#,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "browserNavigate pre-approval: {nav_req_body}"
    );
    assert_eq!(
        nav_req_body["errors"][0]["extensions"]["code"], "GAP_APPROVAL_REQUIRED",
        "T2 browserNavigate without approval must fail closed with GAP_APPROVAL_REQUIRED: {nav_req_body}"
    );

    use gap_core::clock::Clock as _;
    let state_dir = gap_server::runtime_m8::resolve_state_dir(&sf);
    let approval_sk = gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir)
        .expect("approval signing key");
    let nav_url = "https://app.example.com/dashboard";
    let args_hash =
        gap_exec::mutate::canonical_args_hash("web.browserNavigate", &json!({ "url": nav_url }));
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let proof = gap_exec::mutate::sign_approval_proof_v2(
        &approval_sk,
        "default",
        "web",
        "appr-m19-nav-1",
        "human-reviewer",
        decided_at,
        "web.browserNavigate",
        args_hash,
        "idem-m19-nav-1",
    )
    .expect("sign approval proof v2");
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-cua-op")
        .header("Idempotency-Key", "idem-m19-nav-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { browserNavigate(url: "https://app.example.com/dashboard") }"#,
                "extensions": {
                    "gap": {
                        "approval": {
                            "approvalId": proof.approval_id,
                            "decidedBy": proof.decided_by,
                            "decidedAt": decided_at.to_string(),
                            "signature": proof.signature
                        }
                    }
                }
            }))
            .expect("serialize approved navigate"),
        ))
        .expect("build approved request");
    let resp = app.clone().oneshot(req).await.expect("approved response");
    let nav_st = resp.status();
    let nav_bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read approved body");
    let nav_body: Value = serde_json::from_slice(&nav_bytes).expect("approved json");
    assert_eq!(
        nav_st,
        StatusCode::OK,
        "browserNavigate approved: {nav_body}"
    );
    assert!(
        nav_body.get("errors").is_none(),
        "unexpected errors on approved browserNavigate: {nav_body}"
    );
    assert_eq!(
        browser_driver.state().await.nav_history,
        vec![nav_url.to_owned()]
    );
}
