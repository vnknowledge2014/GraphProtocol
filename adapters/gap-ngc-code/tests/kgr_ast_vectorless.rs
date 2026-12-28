//! Integration & traceability tests for `KGR-001`..`KGR-012` (Tree-sitter 0.27 multi-language
//! AST, pure-Rust structured formats, Tier-3 external plugins, symbol-level `BLAKE3` delta, and
//! vectorless `HierarchicalTreeIndex` GraphQL queries).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use gap_core::config::{ExternalGrammarPluginSpec, RetrievalMode};
use gap_core::error::NgcErrorCode;
use gap_core::ids::{TenantId, TenantScope};
use gap_ngc_code::extract::{extract_file, extract_file_partial};
use gap_ngc_code::{
    CODE_GRAPH_SCHEMA_SDL, CodeGraphConnector, CodeIndexConfig, CodeIndexer,
    ExternalGrammarPluginRunner, HierarchicalTreeIndex, Language, ensure_confined_regular_file,
    ensure_confined_rel_path, estimate_tokens_gql022, validate_plugin_spec,
};
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_proto::ngc::v1::{CallContext, Principal, QueryRequest, QueryResponse, query_response};
use gap_store::{Caller, SqliteConfig, SqliteContextStore};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::time::Instant;

fn open_store(dir: &Path) -> Arc<SqliteContextStore> {
    let clock = Arc::new(gap_core::clock::ManualClock::new(1_700_000_000_000));
    Arc::new(
        SqliteContextStore::open(SqliteConfig::new(dir.join("kgr.sqlite")), clock)
            .expect("open store"),
    )
}

fn json_struct(val: JsonValue) -> prost_types::Struct {
    json_map_to_prost_struct(val.as_object().expect("json object"))
}

async fn run_query(
    connector: &CodeGraphConnector<SqliteContextStore>,
    tenant: Option<&str>,
    principal: Option<&str>,
    operation: &str,
    args: JsonValue,
) -> Result<(Vec<JsonMap<String, JsonValue>>, bool), gap_core::error::NgcErrorInfo> {
    let ctx = tenant.map(|t| CallContext {
        tenant_id: t.to_owned(),
        principal: principal.map(|p| Principal {
            id: p.to_owned(),
            ..Principal::default()
        }),
        ..CallContext::default()
    });
    let mut stream = connector
        .query(
            QueryRequest {
                ctx,
                operation: operation.to_owned(),
                arguments: Some(json_struct(args)),
                ..QueryRequest::default()
            },
            CallScope::for_test(Instant::now() + Duration::from_secs(10)),
        )
        .await?;
    let mut rows = Vec::new();
    let mut truncated = false;
    while let Some(item) = stream.next().await {
        let resp: QueryResponse = item?;
        match resp.chunk {
            Some(query_response::Chunk::Rows(rc)) => {
                if let Some(err) = rc.error {
                    return Err(gap_core::error::NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        err.message,
                    ));
                }
                for r in &rc.rows {
                    rows.push(prost_struct_to_json_map(r));
                }
            }
            Some(query_response::Chunk::Complete(c)) => truncated = c.truncated,
            None => {}
        }
    }
    Ok((rows, truncated))
}

fn sha256_file_hex(path: &Path) -> String {
    let bytes = fs::read(path).expect("read binary");
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(unix)]
fn write_executable_script(dir: &Path, name: &str, body: &str) -> (std::path::PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    let mut perms = fs::metadata(&path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    let hash = sha256_file_hex(&path);
    (path, hash)
}

// spec: KGR-001
#[test]
fn kgr_001_all_lang_core_and_structured_parsers_extract_ast_symbols() {
    let cases: &[(&str, Language, &str, &str)] = &[
        (
            "lib.rs",
            Language::Rust,
            "pub struct Engine;\npub fn boot() -> usize { run() }\nfn run() -> usize { 1 }\n",
            "boot",
        ),
        (
            "app.ts",
            Language::TypeScript,
            "import { helper } from './h';\nexport class Svc { run() { helper(); } }\n",
            "Svc",
        ),
        (
            "view.tsx",
            Language::Tsx,
            "export function Card(props: { title: string }) { return <div>{props.title}</div>; }\n",
            "Card",
        ),
        (
            "index.js",
            Language::JavaScript,
            "export function greet(name) { return format(name); }\nfunction format(n) { return n; }\n",
            "greet",
        ),
        (
            "worker.py",
            Language::Python,
            "import os\nclass Job:\n    def execute(self):\n        return helper()\ndef helper():\n    return 1\n",
            "Job",
        ),
        (
            "router.go",
            Language::Go,
            "package router\nimport \"fmt\"\ntype Mux struct{}\nfunc (m *Mux) Handle() { fmt.Println(\"ok\") }\n",
            "Handle",
        ),
        (
            "Main.java",
            Language::Java,
            "package app;\npublic class Main { public int compute() { return 42; } }\n",
            "Main",
        ),
        (
            "core.c",
            Language::C,
            "#include <stdio.h>\nstruct Packet { int len; };\nstatic int *alloc_pkt(int n) { return helper(n); }\n",
            "alloc_pkt",
        ),
        (
            "engine.cpp",
            Language::Cpp,
            "#include <vector>\nnamespace core {\nclass Base {};\nclass Derived : public Base { public: void tick() { step(); } };\n}\n",
            "Derived",
        ),
        (
            "doc.md",
            Language::Markdown,
            "---\ntitle: Guide\ntags: [arch]\n---\n# Guide\n\nUses `boot`.\n\n## Details\n\nBody.\n",
            "Details",
        ),
        (
            "config.json",
            Language::Json,
            "{\"service\": {\"port\": 8080, \"enabled\": true}}\n",
            "service",
        ),
        (
            "gap.toml",
            Language::Toml,
            "[server]\nlisten = \"127.0.0.1:8080\"\n",
            "server",
        ),
        (
            "deploy.yaml",
            Language::Yaml,
            "# deployment\nservice:\n  name: gateway\n  replicas: 2\n",
            "service",
        ),
    ];

    for &(path, lang, src, expected_label) in cases {
        let graph = extract_file(path, lang, src.as_bytes())
            .unwrap_or_else(|e| panic!("failed extracting {path} ({}): {e}", lang.as_str()));
        assert_eq!(graph.language, lang);
        assert!(
            graph.nodes.iter().any(|n| n.label == expected_label),
            "missing `{expected_label}` in {path}: {:?}",
            graph.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
        );
        for n in &graph.nodes {
            assert_eq!(n.signature_hash.len(), 64);
            assert_eq!(n.body_hash.len(), 64);
            assert!(n.end_line >= n.start_line);
        }
    }

    // Without `lang-extended`, Tier-2 grammars report a clean disabled-feature error.
    #[cfg(not(feature = "lang-extended"))]
    {
        let err = extract_file("App.cs", Language::CSharp, b"class App {}")
            .expect_err("lang-extended disabled should reject C#");
        assert!(err.contains("lang-extended") || err.contains("not enabled"));
    }
}

// spec: KGR-001
#[cfg(feature = "lang-extended")]
#[test]
fn kgr_001_lang_extended_extracts_all_tier2_languages() {
    let cases: &[(&str, Language, &str, &str)] = &[
        (
            "App.cs",
            Language::CSharp,
            "using System;\nnamespace Demo { public class Worker { public void Run() { Step(); } } }\n",
            "Worker",
        ),
        (
            "app.rb",
            Language::Ruby,
            "require 'json'\nclass Service\n  def call\n    helper\n  end\nend\n",
            "Service",
        ),
        (
            "api.php",
            Language::Php,
            "<?php\nclass Controller { public function handle() { helper(); } }\n",
            "Controller",
        ),
        (
            "deploy.sh",
            Language::Bash,
            "#!/usr/bin/env bash\nsource ./lib.sh\nfunction deploy() {\n  echo ok\n}\n",
            "deploy",
        ),
        (
            "index.html",
            Language::Html,
            "<!doctype html><html><head><title>GAP</title><script src=\"app.js\"></script></head><body><h1>Docs</h1></body></html>\n",
            "<h1>",
        ),
        (
            "style.css",
            Language::Css,
            "@import \"base.css\";\n.card { color: black; }\n",
            ".card",
        ),
    ];

    for &(path, lang, src, expected_label) in cases {
        let graph = extract_file(path, lang, src.as_bytes())
            .unwrap_or_else(|e| panic!("failed extracting {path}: {e}"));
        assert!(
            graph.nodes.iter().any(|n| n.label == expected_label),
            "missing `{expected_label}` in {path}: {:?}",
            graph.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
        );
    }
}

// spec: KGR-002, KGR-004, KGR-007, KGR-011
#[tokio::test]
async fn kgr_002_004_007_011_vectorless_outline_structural_search_slice_and_citations() {
    let repo = TempDir::new().expect("repo");
    let src_dir = repo.path().join("src");
    fs::create_dir_all(&src_dir).expect("mkdir");
    let auth_bytes = b"/// Validates bearer tokens for incoming requests.\npub fn verify_bearer(token: &str) -> bool {\n    check_prefix(token)\n}\n\npub fn check_prefix(token: &str) -> bool {\n    token.starts_with(\"gap_\")\n}\n";
    fs::write(src_dir.join("auth.rs"), auth_bytes).expect("write auth.rs");
    fs::write(
        src_dir.join("api.rs"),
        b"use crate::auth;\npub fn handle_request(tok: &str) -> bool {\n    verify_bearer(tok)\n}\n",
    )
    .expect("write api.rs");
    let expected_auth_blake3 = blake3::hash(auth_bytes).to_hex().to_string();

    let db = TempDir::new().expect("db");
    let store = open_store(db.path());
    let tenant = TenantScope::new(TenantId::new("acme").expect("tenant"));
    let cfg = CodeIndexConfig::new("svc", repo.path());
    assert_eq!(cfg.retrieval_mode, RetrievalMode::Vectorless);
    assert_eq!(
        HierarchicalTreeIndex::default_retrieval_mode(),
        RetrievalMode::Vectorless
    );

    let mut indexer = CodeIndexer::new(cfg, store, tenant.clone(), Caller::new("idx"));
    let report = indexer.reindex_full().expect("reindex");
    assert!(report.parse_failures.is_empty());

    let connector = CodeGraphConnector::from_indexer("code", &indexer);
    assert!(CODE_GRAPH_SCHEMA_SDL.contains("code_outline"));
    assert!(CODE_GRAPH_SCHEMA_SDL.contains("code_search_structural"));
    assert!(CODE_GRAPH_SCHEMA_SDL.contains("code_symbol_slice"));

    // 1. L0 outline (includeSignatures = false) omits signatures & maintains deterministic hierarchy.
    let (outline_l0, _) = run_query(
        &connector,
        Some("acme"),
        Some("alice"),
        "code_outline",
        json!({ "path": "src/auth.rs", "maxDepth": 3, "includeSignatures": false }),
    )
    .await
    .expect("outline l0");
    assert!(!outline_l0.is_empty());
    assert_eq!(outline_l0[0]["nodeId"], "file::svc::src/auth.rs");
    assert_eq!(outline_l0[0]["repoId"], "svc");
    assert_eq!(outline_l0[0]["path"], "src/auth.rs");
    assert_eq!(outline_l0[0]["blake3"], expected_auth_blake3);
    assert!(outline_l0.iter().all(|row| row["signature"].is_null()));

    // 2. L1 outline (includeSignatures = true) includes signatures & <= 40-token summaries.
    let (outline_l1, _) = run_query(
        &connector,
        Some("acme"),
        Some("alice"),
        "code_outline",
        json!({ "path": "src/auth.rs", "maxDepth": 3, "includeSignatures": true }),
    )
    .await
    .expect("outline l1");
    let vb_row = outline_l1
        .iter()
        .find(|r| r["title"] == "verify_bearer")
        .expect("verify_bearer in outline");
    assert!(
        vb_row["signature"]
            .as_str()
            .is_some_and(|s| s.contains("verify_bearer"))
    );
    assert!(estimate_tokens_gql022(vb_row["summary"].as_str().expect("summary")) <= 40);
    assert!(vb_row["span"].is_object());

    // 3. Vectorless structural search returns grounded citations and zero denseScore.
    let (hits, _) = run_query(
        &connector,
        Some("acme"),
        Some("alice"),
        "code_search_structural",
        json!({
            "query": "verify bearer token",
            "mode": "VECTORLESS",
            "kinds": ["Symbol"],
            "languages": ["rust"],
            "first": 5
        }),
    )
    .await
    .expect("structural search");
    assert!(!hits.is_empty());
    assert_eq!(hits[0]["title"], "verify_bearer");
    assert_eq!(hits[0]["repoId"], "svc");
    assert_eq!(hits[0]["path"], "src/auth.rs");
    assert_eq!(hits[0]["blake3"], expected_auth_blake3);
    assert!(hits[0]["denseScore"].is_null());
    assert!(hits[0]["breadcrumb"].is_array());

    // 4. L2 symbol slice includes callers, callees, hashes, span, and obeys maxTokens budget.
    let sym_id = vb_row["nodeId"].as_str().expect("nodeId");
    let (slice_rows, _) = run_query(
        &connector,
        Some("acme"),
        Some("alice"),
        "code_symbol_slice",
        json!({
            "symbolId": sym_id,
            "includeCallers": true,
            "includeCallees": true,
            "maxTokens": 1200
        }),
    )
    .await
    .expect("symbol slice");
    assert_eq!(slice_rows.len(), 1);
    let slice = &slice_rows[0];
    assert_eq!(slice["repoId"], "svc");
    assert_eq!(slice["path"], "src/auth.rs");
    assert_eq!(slice["blake3"], expected_auth_blake3);
    assert!(
        slice["signatureHash"]
            .as_str()
            .is_some_and(|h| h.len() == 64)
    );
    assert!(slice["bodyHash"].as_str().is_some_and(|h| h.len() == 64));
    assert!(
        slice["source"]
            .as_str()
            .is_some_and(|s| s.contains("check_prefix"))
    );
    assert_eq!(slice["truncated"], false);
    assert!(
        slice["callers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|c| c["label"] == "handle_request"))
    );
    assert!(
        slice["callees"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|c| c["label"] == "check_prefix"))
    );

    // Budget enforcement (`maxTokens = 16` -> ~57 bytes -> truncates cleanly).
    let (tiny_rows, tiny_trunc) = run_query(
        &connector,
        Some("acme"),
        Some("alice"),
        "code_symbol_slice",
        json!({ "symbolId": sym_id, "maxTokens": 16 }),
    )
    .await
    .expect("tiny slice");
    assert!(tiny_trunc);
    assert_eq!(tiny_rows[0]["truncated"], true);
    assert!(tiny_rows[0]["source"].as_str().expect("source").len() <= 57);
}

// spec: KGR-003, KGR-005
#[test]
fn kgr_003_005_blake3_body_only_vs_signature_delta_and_edge_provenance() {
    let repo = TempDir::new().expect("repo");
    fs::write(
        repo.path().join("core.rs"),
        "pub fn target_fn(x: i32) -> i32 {\n    x + 1\n}\n",
    )
    .expect("write core.rs");
    fs::write(
        repo.path().join("caller.rs"),
        "use crate::core;\npub fn invoke(x: i32) -> i32 {\n    target_fn(x)\n}\n",
    )
    .expect("write caller.rs");
    fs::write(
        repo.path().join("unrelated.rs"),
        "pub fn untouched() -> i32 {\n    99\n}\n",
    )
    .expect("write unrelated.rs");

    let db = TempDir::new().expect("db");
    let store = open_store(db.path());
    let tenant = TenantScope::new(TenantId::new("acme").expect("tenant"));
    let mut indexer = CodeIndexer::new(
        CodeIndexConfig::new("delta", repo.path()),
        store,
        tenant,
        Caller::new("idx"),
    );

    let r1 = indexer.index_incremental().expect("initial");
    assert_eq!(r1.files_reindexed, 3);
    let snap1 = indexer.export_golden_snapshot(None).expect("snap1");
    let call_edge = snap1
        .edges
        .iter()
        .find(|e| e.edge_type == "CALLS")
        .expect("CALLS edge");
    assert_eq!(call_edge.resolution, "HEURISTIC");
    assert!((call_edge.confidence - 0.80).abs() < 1e-6);

    // Unchanged pass is strictly idempotent.
    let r2 = indexer.index_incremental().expect("unchanged");
    assert_eq!(r2.files_reindexed, 0);
    assert_eq!(r2.nodes_written, 0);
    assert_eq!(r2.edges_written, 0);

    // Body-only change with unchanged signature/imports: NO dependent dirty-set recomputation!
    fs::write(
        repo.path().join("core.rs"),
        "pub fn target_fn(x: i32) -> i32 {\n    x + 42\n}\n",
    )
    .expect("edit body");
    let r3 = indexer.index_incremental().expect("body-only");
    assert_eq!(r3.files_reindexed, 1);
    assert_eq!(r3.symbols_body_only_updated, 1);
    assert_eq!(r3.symbols_signature_changed, 0);
    assert_eq!(r3.dirty_dependents_recomputed, 0);

    // Signature change triggers 1-hop dependent dirty-set recompute (`caller.rs` only).
    fs::write(
        repo.path().join("core.rs"),
        "pub fn target_fn(x: i32, y: i32) -> i32 {\n    x + y\n}\n",
    )
    .expect("edit sig");
    let r4 = indexer.index_incremental().expect("sig change");
    assert_eq!(r4.files_reindexed, 1);
    assert!(r4.symbols_signature_changed >= 1);
    assert_eq!(r4.dirty_dependents_recomputed, 1);
}

// spec: KGR-006, KGR-012
#[test]
fn kgr_006_012_partial_error_isolation_and_deep_nesting_bounds() {
    let broken_rs = b"pub fn healthy_before() -> i32 { 1 }\npub fn broken( {\n    let x = ;\n";
    let partial = extract_file_partial("broken.rs", Language::Rust, broken_rs)
        .expect("partial parse should not fail");
    assert!(partial.has_syntax_errors);
    assert!(!partial.diagnostics.is_empty());
    assert!(partial.nodes.iter().any(|n| n.label == "healthy_before"));
    assert!(extract_file("broken.rs", Language::Rust, broken_rs).is_err());

    // Deeply nested JSON/blocks never stack-overflow or panic (`KGR-012`).
    let deep_json = format!("{}1{}", "{\"a\":".repeat(120), "}".repeat(120));
    let _ = extract_file("deep.json", Language::Json, deep_json.as_bytes());
    let deep_rs = format!("pub fn f() {{ {} }}", "{ let x = 1; ".repeat(320));
    let mut closed = deep_rs;
    closed.push_str(&"}".repeat(320));
    let _ = extract_file_partial("deep.rs", Language::Rust, closed.as_bytes());
}

// spec: KGR-008, KGR-009
#[tokio::test]
async fn kgr_008_009_path_traversal_symlink_confinement_and_tenant_isolation() {
    assert!(ensure_confined_rel_path("../secret.rs").is_err());
    assert!(ensure_confined_rel_path("/etc/passwd").is_err());
    assert!(ensure_confined_rel_path("src/a\0b.rs").is_err());
    assert!(ensure_confined_rel_path("src/ok.rs").is_ok());

    let repo = TempDir::new().expect("repo");
    let outside = TempDir::new().expect("outside");
    let secret = outside.path().join("secret.rs");
    fs::write(&secret, "pub fn top_secret() {}\n").expect("write secret");
    fs::write(repo.path().join("ok.rs"), "pub fn public_fn() {}\n").expect("write ok");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&secret, repo.path().join("escape.rs")).expect("symlink");
        let canon = fs::canonicalize(repo.path()).expect("canon");
        assert!(ensure_confined_regular_file(&canon, &repo.path().join("escape.rs")).is_err());
    }

    let db = TempDir::new().expect("db");
    let store = open_store(db.path());
    let tenant_a = TenantScope::new(TenantId::new("tenant-a").expect("ta"));
    let mut indexer = CodeIndexer::new(
        CodeIndexConfig::new("sec_repo", repo.path()),
        store,
        tenant_a,
        Caller::new("idx"),
    );
    indexer.reindex_full().expect("reindex");
    let connector = CodeGraphConnector::from_indexer("sec", &indexer);

    // `code_outline` rejects `..` path traversal.
    let err = run_query(
        &connector,
        Some("tenant-a"),
        Some("alice"),
        "code_outline",
        json!({ "path": "../secret.rs" }),
    )
    .await
    .expect_err("path traversal rejected");
    assert_eq!(err.code, NgcErrorCode::InvalidArgument);

    // Cross-tenant queries return empty / cannot see tenant-a data (`KGR-009`, `INV-09`).
    let (other_outline, _) = run_query(
        &connector,
        Some("tenant-b"),
        Some("mallory"),
        "code_outline",
        json!({}),
    )
    .await
    .expect("outline tenant b");
    assert!(other_outline.is_empty());
    let (other_search, _) = run_query(
        &connector,
        Some("tenant-b"),
        Some("mallory"),
        "code_search_structural",
        json!({ "query": "public_fn" }),
    )
    .await
    .expect("search tenant b");
    assert!(other_search.is_empty());
    let (other_slice, _) = run_query(
        &connector,
        Some("tenant-b"),
        Some("mallory"),
        "code_symbol_slice",
        json!({ "symbolId": "node::sec_repo::ok.rs::sym:public_fn" }),
    )
    .await
    .expect("slice tenant b");
    assert!(other_slice.is_empty());
}

// spec: KGR-010
#[tokio::test]
async fn kgr_010_external_grammar_plugin_validation_hash_env_scrub_timeout_and_cap() {
    let valid_hash = "a".repeat(64);
    assert!(
        validate_plugin_spec(&ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: "relative/bin".to_owned(),
            sha256: valid_hash.clone(),
            args: Vec::new(),
        })
        .is_err()
    );
    assert!(
        validate_plugin_spec(&ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: "/usr/bin/zig-parser".to_owned(),
            sha256: "short".to_owned(),
            args: Vec::new(),
        })
        .is_err()
    );
    assert!(
        validate_plugin_spec(&ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: "/usr/bin/../bin/sh".to_owned(),
            sha256: valid_hash,
            args: Vec::new(),
        })
        .is_err()
    );

    #[cfg(unix)]
    {
        let tmp = TempDir::new().expect("tmp");
        let runner = ExternalGrammarPluginRunner::default()
            .with_timeout(Duration::from_millis(5_000))
            .with_max_stdout_bytes(4096);

        // 1. Valid pinned plugin returns PluginExtractedFileGraph with scrubbed env (zero secret leak).
        let (ok_bin, ok_hash) = write_executable_script(
            tmp.path(),
            "ok_plugin.sh",
            "#!/bin/sh\ncat >/dev/null\nif [ -n \"$HOME\" ] || [ -n \"$GAP_TEST_SECRET_TOKEN\" ]; then exit 42; fi\nprintf '%s' '{\"rel_path\":\"main.zig\",\"language\":\"zig\",\"grammar_version\":\"0.1\",\"nodes\":[{\"local_key\":\"sym:main\",\"node_type\":\"Symbol\",\"label\":\"main\",\"symbol_kind\":\"function\",\"signature\":\"pub fn main() void\",\"start_line\":1,\"end_line\":1,\"start_byte\":0,\"end_byte\":18}]}'\n",
        );
        let ok_spec = ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: ok_bin.display().to_string(),
            sha256: ok_hash,
            args: Vec::new(),
        };
        let out = runner
            .extract(&ok_spec, "main.zig", b"pub fn main() void {}")
            .await
            .expect("pinned plugin succeeds");
        let labels: BTreeSet<&str> = out.nodes.iter().map(|n| n.label.as_str()).collect();
        assert!(labels.contains("main"));

        // 2. Hash mismatch fails closed.
        let mut bad_hash_spec = ok_spec.clone();
        bad_hash_spec.sha256 = "0".repeat(64);
        assert!(
            runner
                .extract(&bad_hash_spec, "main.zig", b"pub fn main() void {}")
                .await
                .is_err()
        );

        // 3. Timeout kills slow plugin cleanly.
        let (slow_bin, slow_hash) = write_executable_script(
            tmp.path(),
            "slow_plugin.sh",
            "#!/bin/sh\ncat >/dev/null\nexec /bin/sleep 10\n",
        );
        let slow_spec = ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: slow_bin.display().to_string(),
            sha256: slow_hash,
            args: Vec::new(),
        };
        let slow_err = runner
            .extract(&slow_spec, "slow.zig", b"fn s() {}")
            .await
            .expect_err("slow plugin times out");
        assert!(slow_err.to_string().contains("timeout"));

        // 4. Oversized stdout rejected immediately even when child keeps stderr open.
        let (loud_bin, loud_hash) = write_executable_script(
            tmp.path(),
            "loud_plugin.sh",
            "#!/bin/sh\ncat >/dev/null\ni=0\nwhile [ \"$i\" -lt 600 ]; do\n  printf 'xxxxxxxxxx\\n'\n  i=$((i + 1))\ndone\nexec /bin/sleep 10\n",
        );
        let loud_spec = ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: loud_bin.display().to_string(),
            sha256: loud_hash,
            args: Vec::new(),
        };
        let loud_err = runner
            .extract(&loud_spec, "loud.zig", b"fn l() {}")
            .await
            .expect_err("oversized stdout rejected");
        assert!(
            loud_err.to_string().contains("byte cap"),
            "expected byte cap error, got: {loud_err}"
        );

        // 5. Oversized stderr rejected immediately even when child keeps stdout open.
        let (loud_err_bin, loud_err_hash) = write_executable_script(
            tmp.path(),
            "loud_stderr_plugin.sh",
            "#!/bin/sh\ncat >/dev/null\ni=0\nwhile [ \"$i\" -lt 7000 ]; do\n  printf 'eeeeeeeeee\\n' >&2\n  i=$((i + 1))\ndone\nexec /bin/sleep 10\n",
        );
        let loud_err_spec = ExternalGrammarPluginSpec {
            language: "zig".to_owned(),
            command: loud_err_bin.display().to_string(),
            sha256: loud_err_hash,
            args: Vec::new(),
        };
        let stderr_err = runner
            .extract(&loud_err_spec, "loud_err.zig", b"fn e() {}")
            .await
            .expect_err("oversized stderr rejected");
        assert!(
            stderr_err.to_string().contains("byte cap"),
            "expected stderr byte cap error, got: {stderr_err}"
        );
    }
}

// spec: KGR-010
#[cfg(unix)]
#[tokio::test]
async fn kgr_010_indexer_invokes_external_grammar_plugin_and_isolates_failures() {
    let tmp = TempDir::new().expect("tmp");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    fs::write(repo.join("main.zig"), "pub fn zig_entry() void {}\n").expect("write main.zig");
    fs::write(repo.join("broken.zig"), "BROKEN\n").expect("write broken.zig");
    fs::write(repo.join("ok.rs"), "pub fn healthy_rust() {}\n").expect("write ok.rs");

    let (plugin_bin, plugin_hash) = write_executable_script(
        tmp.path(),
        "zig_indexer_plugin.sh",
        "#!/bin/sh\nbody=$(cat)\ncase \"$body\" in\n  *broken.zig*) echo 'bad syntax' >&2; exit 7 ;;\nesac\nprintf '%s' '{\"rel_path\":\"main.zig\",\"language\":\"zig\",\"grammar_version\":\"0.1\",\"nodes\":[{\"local_key\":\"sym:zig_entry\",\"node_type\":\"Symbol\",\"label\":\"zig_entry\",\"symbol_kind\":\"function\",\"signature\":\"pub fn zig_entry() void\",\"start_line\":1,\"end_line\":1,\"start_byte\":0,\"end_byte\":26}]}'\n",
    );
    let plugin_spec = ExternalGrammarPluginSpec {
        language: "zig".to_owned(),
        command: plugin_bin.display().to_string(),
        sha256: plugin_hash,
        args: Vec::new(),
    };

    let store = open_store(tmp.path());
    let tenant = TenantScope::new(TenantId::new("t-plug").expect("tenant"));
    let cfg =
        CodeIndexConfig::new("plug_repo", &repo).with_external_grammar_plugins(vec![plugin_spec]);
    let mut indexer = CodeIndexer::new(cfg, Arc::clone(&store), tenant, Caller::new("idx"));

    let r1 = indexer.index_incremental().expect("incremental index");
    assert_eq!(r1.files_scanned, 3);
    assert_eq!(r1.files_reindexed, 2, "main.zig and ok.rs succeed");
    assert_eq!(r1.parse_failures.len(), 1, "broken.zig isolated");
    assert_eq!(r1.parse_failures[0].path, "broken.zig");
    assert_eq!(r1.parse_failures[0].language.as_deref(), Some("zig"));

    let citations = indexer.citations();
    let zig_cit = citations
        .get("node::plug_repo::main.zig::sym:zig_entry")
        .expect("zig symbol citation indexed");
    assert_eq!(zig_cit.language, "zig");
    assert!(
        citations.contains_key("node::plug_repo::ok.rs::sym:healthy_rust"),
        "healthy sibling rust file must still be indexed"
    );

    // Second pass skips unchanged healthy plugin & rust files.
    let r2 = indexer.index_incremental().expect("second pass");
    assert_eq!(r2.files_unchanged, 2);
    assert_eq!(r2.files_reindexed, 0);
    assert_eq!(r2.parse_failures.len(), 1);
}
