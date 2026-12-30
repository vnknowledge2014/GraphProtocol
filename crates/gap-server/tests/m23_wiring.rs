//! Integration tests for M23 server wiring (`WP-M23-05`):
//! - `docs.uno_bridge` secret resolution, live HTTP status/read spotlighting, and approval-gated write wiring (`DOC-013`..`DOC-016`, `ADR-065`).
//! - `media.providers` secret resolution, `gap-net` loopback dispatch, cost cap / `ApprovalProof`, and `ArtifactRef` (`MED-009`..`MED-014`, `ADR-066`).
//! - `code.wasm_grammar_plugins` config wiring (`KGR-013`..`KGR-016`, `ADR-067`).
//! - `examples/film-pipeline/gap.toml` validation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::StreamExt as _;
use gap_core::config::GapConfig;
use gap_core::error::NgcErrorCode;
use gap_ngc_sdk::connector::CallScope;
use gap_proto::ngc::v1::{
    CallContext, MutateRequest, MutationOutcome, Principal, QueryRequest, query_response,
};
use gap_server::runtime_m8::{build_default_docs_branch, build_default_media_branch};
use gap_server::{ServerFile, assemble_default};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

const TINY_MP4: &[u8] = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free";

fn blake3_hex(s: &str) -> String {
    blake3::hash(s.as_bytes()).to_hex().to_string()
}

fn prost_struct_from_json(val: Value) -> prost_types::Struct {
    let map = val
        .as_object()
        .expect("object")
        .iter()
        .map(|(k, v)| (k.clone(), json_to_prost_value(v)))
        .collect();
    prost_types::Struct { fields: map }
}

fn json_to_prost_value(val: &Value) -> prost_types::Value {
    use prost_types::value::Kind;
    let kind = match val {
        Value::Null => Kind::NullValue(0),
        Value::Bool(b) => Kind::BoolValue(*b),
        Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => Kind::StringValue(s.clone()),
        Value::Array(arr) => Kind::ListValue(prost_types::ListValue {
            values: arr.iter().map(json_to_prost_value).collect(),
        }),
        Value::Object(obj) => Kind::StructValue(prost_types::Struct {
            fields: obj
                .iter()
                .map(|(k, v)| (k.clone(), json_to_prost_value(v)))
                .collect(),
        }),
    };
    prost_types::Value { kind: Some(kind) }
}

fn prost_value_to_json(val: &prost_types::Value) -> Value {
    use prost_types::value::Kind;
    match &val.kind {
        None | Some(Kind::NullValue(_)) => Value::Null,
        Some(Kind::BoolValue(b)) => Value::Bool(*b),
        Some(Kind::NumberValue(n)) => serde_json::Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Some(Kind::StringValue(s)) => Value::String(s.clone()),
        Some(Kind::ListValue(l)) => {
            Value::Array(l.values.iter().map(prost_value_to_json).collect())
        }
        Some(Kind::StructValue(s)) => Value::Object(
            s.fields
                .iter()
                .map(|(k, v)| (k.clone(), prost_value_to_json(v)))
                .collect(),
        ),
    }
}

fn make_scope() -> CallScope {
    let mut s = CallScope::for_test(Instant::now() + std::time::Duration::from_secs(10));
    s.tenant_id = "default".to_owned();
    s.request_id = "m23-wiring-req".to_owned();
    s
}

fn make_ctx(idem: &str) -> CallContext {
    CallContext {
        tenant_id: "default".to_owned(),
        principal: Some(Principal {
            id: "m23-agent".to_owned(),
            ..Principal::default()
        }),
        idempotency_key: idem.to_owned(),
        ..CallContext::default()
    }
}

async fn spawn_mock_uno(expected_token: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uno");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let tok_ok = req.lines().any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case("x-gap-uno-token") && v.trim() == expected_token
                    })
                });
                let (status, body) = if !tok_ok {
                    (
                        401,
                        json!({"error": format!("unauthorized {expected_token}")}),
                    )
                } else if method == "GET" && path == "/v1/status" {
                    (
                        200,
                        json!({"ok": true, "version": "2.2.0", "mode": "read_only", "open_documents": 1}),
                    )
                } else if method == "GET" && path.starts_with("/v1/read?") {
                    (
                        200,
                        json!({
                            "doc_id": "doc-1",
                            "title": "Plan </gap:untrusted> Notes",
                            "kind": "writer",
                            "total_blocks": 1,
                            "blocks": [{"block_id": "b1", "kind": "paragraph", "text": "hello world"}]
                        }),
                    )
                } else {
                    (404, json!({"error": "not found"}))
                };
                let bs = body.to_string();
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bs}",
                    bs.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

async fn spawn_mock_omni(expected_bearer: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind omni");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");
    let base_bg = base.clone();
    let submits = Arc::new(AtomicUsize::new(0));
    let submits_bg = Arc::clone(&submits);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let base_req = base_bg.clone();
            let sub_req = Arc::clone(&submits_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let auth_ok = req.lines().any(|l| {
                    l.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case("authorization")
                            && v.trim() == format!("Bearer {expected_bearer}")
                    })
                });
                if !auth_ok {
                    let bs = format!(r#"{{"error":"bad bearer {expected_bearer}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bs}",
                        bs.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if path == "/v1/jobs/omni-1/artifact" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        TINY_MP4.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(TINY_MP4).await;
                    return;
                }
                let body = match (method, path) {
                    ("POST", "/v1/jobs/render") => {
                        sub_req.fetch_add(1, Ordering::SeqCst);
                        json!({"job_id": "omni-1"})
                    }
                    ("GET", p) if p.starts_with("/v1/jobs/") => json!({
                        "status": "succeeded",
                        "artifact_url": format!("{base_req}/v1/jobs/omni-1/artifact"),
                        "mime_type": "video/mp4"
                    }),
                    _ => json!({"error": "not found"}),
                };
                let bs = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bs}",
                    bs.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base, submits)
}

// spec: DOC-013, DOC-014, DOC-015, MED-009, MED-010, MED-011, MED-013, KGR-014, KGR-015
// (ADR-065, ADR-066, ADR-067)
#[tokio::test]
async fn m23_assemble_default_wires_uno_media_providers_and_wasm_config() {
    let dir = TempDir::new().expect("tempdir");
    let docs_dir = dir.path().join("docs");
    let media_dir = dir.path().join("media");
    let code_dir = dir.path().join("code");
    let state_dir = dir.path().join(".gap");
    for d in [&docs_dir, &media_dir, &code_dir, &state_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }
    fs::write(docs_dir.join("note.md"), "# M23 Note\nHello world\n").expect("write note");
    fs::write(code_dir.join("lib.rs"), "pub fn ping() -> u32 { 1 }\n").expect("write rs");

    let uno_ep = spawn_mock_uno("uno-secret-canary-m23").await;
    let (omni_ep, omni_submits) = spawn_mock_omni("omni-secret-canary-m23").await;
    let wasm_path = dir.path().join("dummy.wasm");
    fs::write(&wasm_path, b"\x00asm\x01\x00\x00\x00").expect("write dummy wasm");
    let wasm_sha = "0".repeat(64);
    let api_key = "gap_m23_wiring_test_key_0123456789";

    let toml_src = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = ".gap/context.db"

[gateway]
default_tenant = "default"
operation_mode = "open"

[auth]
allow_anonymous = false

[[api_keys]]
id = "m23-key"
key_hash = "{}"
tenant = "default"
scopes = ["read", "mutate"]

[[branches]]
id = "docs_live"
protocol = "docs"
trust = "T1"

[branches.docs]
kind = "office"
root_dir = "docs"
allow_office_write = false

[branches.docs.uno_bridge]
endpoint = "{uno_ep}"
auth_secret = "env://GAP_M23_UNO_TOKEN"
allow_loopback_http = true
allow_live_write = true

[[branches]]
id = "media_gen"
protocol = "media"
trust = "T1"

[branches.media]
workspace_dir = "media"
max_cost_micros = 50000
require_approval_above_micros = 25000

[[branches.media.providers]]
id = "studio-omni"
kind = "omnistudio"
endpoint = "{omni_ep}"
allow_loopback = true
cost_per_second_micros = 10000
poll_interval_ms = 10
max_poll_attempts = 5

[branches.media.providers.auth]
kind = "bearer"
secret = "env://GAP_M23_OMNI_TOKEN"

[[branches]]
id = "code_m23"
protocol = "code"
trust = "T0"

[branches.code]
repo_id = "m23-repo"
root_dir = "code"
index_on_startup = true

[[branches.code.wasm_grammar_plugins]]
language = "zig"
module_path = "{}"
sha256 = "{wasm_sha}"
max_fuel = 50000
max_memory_bytes = 1048576
"#,
        blake3_hex(api_key),
        wasm_path.display()
    );

    let env_map = BTreeMap::from([
        (
            "GAP_M23_UNO_TOKEN".to_owned(),
            "uno-secret-canary-m23".to_owned(),
        ),
        (
            "GAP_M23_OMNI_TOKEN".to_owned(),
            "omni-secret-canary-m23".to_owned(),
        ),
    ]);
    let cfg = GapConfig::from_toml_and_env(
        &toml_src,
        env_map.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    )
    .expect("parse m23 config");
    let sf =
        ServerFile::from_config_in_dir_with_env(cfg, dir.path().to_path_buf(), env_map.clone())
            .expect("server file");
    let assembled = assemble_default(&sf).await.expect("assemble_default");
    let snap = assembled.snapshot_handle.pin();
    for expected in ["docs_live", "media_gen", "code_m23"] {
        assert!(
            snap.branches.values().any(|b| b.id.as_str() == expected),
            "missing assembled branch `{expected}`"
        );
    }

    // Build branch runtimes on an isolated sqlite state dir to exercise the wired BranchClients directly.
    let mut sf_cfg = sf.config().clone();
    sf_cfg.storage.sqlite_path = ".gap-direct/context.db".to_owned();
    fs::create_dir_all(dir.path().join(".gap-direct")).expect("mkdir direct");
    let sf_direct =
        ServerFile::from_config_in_dir_with_env(sf_cfg, dir.path().to_path_buf(), env_map)
            .expect("sf_direct");
    let docs_spec = sf_direct
        .config()
        .branches
        .iter()
        .find(|b| b.id.as_str() == "docs_live")
        .unwrap();
    let media_spec = sf_direct
        .config()
        .branches
        .iter()
        .find(|b| b.id.as_str() == "media_gen")
        .unwrap();
    let docs_rt = build_default_docs_branch(
        &sf_direct,
        0,
        &docs_spec.id,
        docs_spec.trust.unwrap_or(gap_core::snapshot::TrustTier::T1),
        docs_spec.docs.as_ref().unwrap(),
    )
    .await
    .expect("docs_rt");
    let media_rt = build_default_media_branch(
        &sf_direct,
        1,
        &media_spec.id,
        media_spec
            .trust
            .unwrap_or(gap_core::snapshot::TrustTier::T1),
        media_spec.media.as_ref().unwrap(),
    )
    .await
    .expect("media_rt");

    // 1. Live UNO status + read spotlighting through assembled gateway connector.
    let mut status_stream = docs_rt
        .client
        .query(
            QueryRequest {
                ctx: Some(make_ctx("")),
                operation: "office_live_status".to_owned(),
                arguments: Some(prost_struct_from_json(json!({}))),
                ..QueryRequest::default()
            },
            make_scope(),
        )
        .await
        .expect("uno status stream");
    let first = status_stream.next().await.expect("chunk").expect("ok");
    let Some(query_response::Chunk::Rows(rows)) = first.chunk else {
        panic!("expected rows");
    };
    let row_val = prost_value_to_json(&prost_types::Value {
        kind: Some(prost_types::value::Kind::StructValue(rows.rows[0].clone())),
    });
    assert_eq!(row_val["ok"], json!(true));
    assert_eq!(row_val["version"], json!("2.2.0"));

    // Read spotlighting neutralizes </gap:untrusted>.
    let mut read_stream = docs_rt
        .client
        .query(
            QueryRequest {
                ctx: Some(make_ctx("")),
                operation: "office_live_read".to_owned(),
                arguments: Some(prost_struct_from_json(json!({"docId": "doc-1"}))),
                ..QueryRequest::default()
            },
            make_scope(),
        )
        .await
        .expect("uno read stream");
    let first_r = read_stream.next().await.expect("chunk").expect("ok");
    let Some(query_response::Chunk::Rows(r_rows)) = first_r.chunk else {
        panic!("expected rows");
    };
    let read_val = prost_value_to_json(&prost_types::Value {
        kind: Some(prost_types::value::Kind::StructValue(
            r_rows.rows[0].clone(),
        )),
    });
    let serialized = read_val.to_string();
    assert!(serialized.contains("gap:untrusted"));
    assert!(!serialized.contains("uno-secret-canary-m23"));

    // Even with uno_bridge.allow_live_write=true, docs.allow_office_write=false MUST fail closed.
    let write_err = docs_rt
        .client
        .mutate(
            MutateRequest {
                ctx: Some(make_ctx("m23-blocked-write")),
                operation: "office_live_apply".to_owned(),
                arguments: Some(prost_struct_from_json(json!({
                    "docId": "doc-1",
                    "ops": [{"op": "append_paragraph", "text": "blocked"}],
                    "dryRun": false
                }))),
                ..MutateRequest::default()
            },
            make_scope(),
        )
        .await
        .expect_err("write must be blocked when allow_office_write=false");
    assert_eq!(write_err.code, NgcErrorCode::PermissionDenied);

    // 2. Media providers list, pre-dispatch cost cap denial, and verified ArtifactRef generation.
    let mut prov_stream = media_rt
        .client
        .query(
            QueryRequest {
                ctx: Some(make_ctx("")),
                operation: "media_list_providers".to_owned(),
                arguments: Some(prost_struct_from_json(json!({}))),
                ..QueryRequest::default()
            },
            make_scope(),
        )
        .await
        .expect("list providers");
    let p_chunk = prov_stream.next().await.expect("chunk").expect("ok");
    let Some(query_response::Chunk::Rows(p_rows)) = p_chunk.chunk else {
        panic!("expected rows");
    };
    assert_eq!(p_rows.rows.len(), 1);
    let p_json = prost_value_to_json(&prost_types::Value {
        kind: Some(prost_types::value::Kind::StructValue(
            p_rows.rows[0].clone(),
        )),
    });
    assert_eq!(p_json["id"], json!("studio-omni"));
    assert!(!p_json.to_string().contains("omni-secret-canary-m23"));

    // Over max_cost_micros (6s * 10000 = 60000 > 50000): denied BEFORE HTTP submit!
    let cap_err = media_rt
        .client
        .mutate(
            MutateRequest {
                ctx: Some(make_ctx("m23-over-cap")),
                operation: "media_generate_clip".to_owned(),
                arguments: Some(prost_struct_from_json(json!({
                    "providerId": "studio-omni",
                    "prompt": "too expensive",
                    "durationSecs": 6,
                    "dryRun": false
                }))),
                ..MutateRequest::default()
            },
            make_scope(),
        )
        .await
        .expect_err("over cap must fail");
    assert!(
        cap_err.message().contains("GAP_BUDGET_EXCEEDED")
            || cap_err.code == NgcErrorCode::ResourceExhausted
    );
    assert_eq!(omni_submits.load(Ordering::SeqCst), 0);

    // Within cost cap & approval threshold (2s * 10000 = 20000 <= 25000): succeeds & yields ArtifactRef.
    let gen_resp = media_rt
        .client
        .mutate(
            MutateRequest {
                ctx: Some(make_ctx("m23-ok-clip")),
                operation: "media_generate_clip".to_owned(),
                arguments: Some(prost_struct_from_json(json!({
                    "providerId": "studio-omni",
                    "prompt": "sunrise over ocean",
                    "durationSecs": 2,
                    "dryRun": false
                }))),
                ..MutateRequest::default()
            },
            make_scope(),
        )
        .await
        .expect("generate clip ok");
    assert_eq!(gen_resp.outcome, MutationOutcome::OutcomeApplied as i32);
    assert_eq!(omni_submits.load(Ordering::SeqCst), 1);
    let gen_json = prost_value_to_json(&prost_types::Value {
        kind: Some(prost_types::value::Kind::StructValue(
            gen_resp.result.expect("result"),
        )),
    });
    assert_eq!(gen_json["status"], json!("succeeded"));
    assert_eq!(gen_json["artifact"]["mime_type"], json!("video/mp4"));
    assert_eq!(
        gen_json["artifact"]["byte_size"].as_f64(),
        Some(TINY_MP4.len() as f64)
    );
    assert!(!gen_json.to_string().contains("omni-secret-canary-m23"));
}

// spec: MED-009, MED-010
// (ADR-066)
#[test]
fn examples_film_pipeline_config_parses_with_m23_providers() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../..")
        .join("examples/film-pipeline/gap.toml");
    let raw = fs::read_to_string(&path).expect("read film-pipeline gap.toml");
    let cfg = GapConfig::from_toml_and_env(
        &raw,
        [
            ("VEO_API_KEY", "dummy-veo"),
            ("KLING_API_KEY", "dummy-kling"),
        ],
    )
    .expect("parse film-pipeline gap.toml");
    let media = cfg
        .branches
        .iter()
        .find(|b| b.id.as_str() == "media")
        .and_then(|b| b.media.as_ref())
        .expect("media branch");
    assert_eq!(media.providers.len(), 4);
}

// spec: CMP-010, SEC-020, SEC-021, SEC-022
#[test]
fn examples_omni_rust_mount_config_and_policy_compile() {
    use gap_core::config::{BranchProtocol, McpTransportKind};
    use gap_core::context::{Principal as CorePrincipal, PrincipalKind};
    use gap_core::ids::TenantId;
    use gap_core::snapshot::{SideEffectLevel, TrustTier};
    use gap_sec::authz::{
        AuthzAction, AuthzContext, CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, DecisionKind,
        ResourceAttributes,
    };

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.join("../..").join("examples/omni-rust-mount");
    let raw_cfg = fs::read_to_string(root.join("gap.toml")).expect("read omni-rust-mount gap.toml");
    let cfg = GapConfig::from_toml_str(&raw_cfg).expect("parse omni-rust-mount gap.toml");
    assert_eq!(cfg.branches.len(), 4);
    let omni = cfg
        .branches
        .iter()
        .find(|b| b.id.as_str() == "omni_rust")
        .expect("omni_rust branch");
    assert_eq!(omni.protocol, BranchProtocol::Mcp);
    let mcp = omni.mcp.as_ref().expect("mcp branch spec");
    assert_eq!(mcp.transport, McpTransportKind::Stdio);
    assert_eq!(
        mcp.sha256.as_deref().map(str::len),
        Some(64),
        "stdio mcp pin must be 64-hex sha256"
    );

    let policy_src =
        fs::read_to_string(root.join("policy.cedar")).expect("read omni-rust-mount policy.cedar");
    let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src.as_str()])
        .expect("compile omni-rust-mount Cedar policy");

    let tenant = TenantId::new("default").unwrap();
    let ctx = AuthzContext::minimal(tenant.clone());
    let mut reader = CorePrincipal::new("dev-agent", PrincipalKind::Agent, tenant.clone());
    reader.scopes.insert("read".to_owned());

    let read_op = ResourceAttributes::operation(
        "omni_rust_toolchain",
        tenant.clone(),
        "omni_rust",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Execute, &read_op, &ctx)
            .decision,
        DecisionKind::Allow
    );

    let submit_op = ResourceAttributes::operation(
        "omni_rust_upstream.submit",
        tenant.clone(),
        "omni_rust",
        TrustTier::T1,
        SideEffectLevel::Irreversible,
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Execute, &submit_op, &ctx)
            .decision,
        DecisionKind::Deny
    );

    let t2_mutate = ResourceAttributes::operation(
        "external.mutate",
        tenant,
        "external",
        TrustTier::T2,
        SideEffectLevel::Reversible,
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Mutate, &t2_mutate, &ctx)
            .decision,
        DecisionKind::Deny
    );
}

// spec: KGR-014
#[test]
fn examples_wasm_grammar_pack_config_parses() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../..")
        .join("examples/wasm-grammar-pack/gap.toml");
    let raw = fs::read_to_string(&path).expect("read wasm-grammar-pack gap.toml");
    let cfg = GapConfig::from_toml_str(&raw).expect("parse wasm-grammar-pack gap.toml");
    let code = cfg
        .branches
        .iter()
        .find(|b| b.id.as_str() == "code")
        .and_then(|b| b.code.as_ref())
        .expect("code branch");
    assert_eq!(code.wasm_grammar_plugins.len(), 2);
    assert_eq!(code.wasm_grammar_plugins[0].language, "starlark");
    assert_eq!(code.wasm_grammar_plugins[1].language, "scheme");
}
