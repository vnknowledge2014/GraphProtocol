//! M23 tests for expanded `lang-extended` grammars (Swift, Kotlin, SQL, Protobuf, GraphQL)
//! and pure-compute sandboxed `wasmi` WASM grammar plugins (`KGR-013`..`KGR-016`, `ADR-067`).

#[cfg(feature = "wasm-grammars")]
use std::fs;
#[cfg(feature = "wasm-grammars")]
use std::sync::Arc;

#[cfg(feature = "wasm-grammars")]
use gap_core::clock::ManualClock;
use gap_core::config::WasmGrammarPluginSpec;
#[cfg(feature = "wasm-grammars")]
use gap_core::ids::{TenantId, TenantScope};
#[cfg(feature = "wasm-grammars")]
use gap_ngc_code::{CodeIndexConfig, CodeIndexer};
use gap_ngc_code::{Language, WasmGrammarRunner, extract};
#[cfg(feature = "wasm-grammars")]
use gap_store::{Caller, SqliteConfig, SqliteContextStore};
#[cfg(feature = "wasm-grammars")]
use sha2::{Digest, Sha256};

#[cfg(feature = "wasm-grammars")]
fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    d.iter().map(|b| format!("{b:02x}")).collect()
}

// spec: KGR-013
// (ADR-067)
#[test]
fn expanded_five_languages_extract_or_report_feature_disabled() {
    let samples = [
        (
            "App.swift",
            Language::Swift,
            "import Foundation\nstruct Greeter {\n  func greet(name: String) -> String { return name }\n}\n",
        ),
        (
            "Main.kt",
            Language::Kotlin,
            "import kotlin.io.println\nclass Greeter {\n  fun greet(name: String): String { return name }\n}\n",
        ),
        (
            "schema.sql",
            Language::Sql,
            "CREATE TABLE users (id INT PRIMARY KEY, email TEXT);\nCREATE VIEW active_users AS SELECT id FROM users;\n",
        ),
        (
            "service.proto",
            Language::Protobuf,
            "syntax = \"proto3\";\nimport \"common.proto\";\nmessage Ping { string msg = 1; }\nservice Echo { rpc Send(Ping) returns (Ping); }\n",
        ),
        (
            "schema.graphql",
            Language::Graphql,
            "type User { id: ID! name: String! }\nenum Role { ADMIN USER }\ninterface Node { id: ID! }\n",
        ),
    ];

    for (path, lang, src) in samples {
        assert_eq!(Language::from_path(std::path::Path::new(path)), Some(lang));
        #[cfg(feature = "lang-extended")]
        {
            let g = extract::extract_file(path, lang, src.as_bytes())
                .unwrap_or_else(|e| panic!("{path} failed to parse: {e}"));
            assert!(
                g.nodes.len() >= 2,
                "{path} expected module + symbol(s), got {:?}",
                g.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
            );
        }
        #[cfg(not(feature = "lang-extended"))]
        {
            let err = extract::extract_file(path, lang, src.as_bytes())
                .expect_err("disabled lang-extended must fail cleanly");
            assert!(err.contains("not enabled") || err.contains("lang-extended"));
        }
    }
}

// spec: KGR-014, KGR-015, KGR-016
// (ADR-067)
#[cfg(not(feature = "wasm-grammars"))]
#[test]
fn wasm_grammar_disabled_returns_unsupported_feature() {
    let runner = WasmGrammarRunner::default();
    let spec = WasmGrammarPluginSpec {
        language: "zig".to_owned(),
        module_path: "/opt/gap/zig.wasm".to_owned(),
        sha256: "0".repeat(64),
        max_fuel: 100_000,
        max_memory_bytes: 1_048_576,
        timeout_ms: None,
    };
    let err = runner
        .extract(&spec, "main.zig", b"pub fn main() void {}")
        .expect_err("disabled wasm-grammars must return unsupported error");
    assert!(err.to_string().contains("GAP_UNSUPPORTED_FEATURE"));
}

// spec: KGR-014, KGR-015, KGR-016
// (ADR-067)
#[cfg(feature = "wasm-grammars")]
#[test]
fn wasm_grammar_sandbox_happy_path_and_all_traps() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Happy-path pure-compute module emitting valid PluginExtractedFileGraph JSON.
    let ok_json = r#"{"rel_path":"main.nim","language":"nim","grammar_version":"wasm-1.0","nodes":[{"local_key":"sym:nim:1:main","node_type":"Symbol","label":"main","symbol_kind":"function","start_line":1,"end_line":1,"start_byte":0,"end_byte":21,"signature":"proc main() = discard"}],"refs":[]}"#;
    let ok_len = ok_json.len();
    let ok_wat = format!(
        r#"(module
          (memory (export "memory") 1 4)
          (data (i32.const 1024) "{esc}")
          (func (export "gap_alloc") (param i32) (result i32) (i32.const 4096))
          (func (export "gap_extract") (param i32 i32) (result i64)
            (i64.or
              (i64.shl (i64.const 1024) (i64.const 32))
              (i64.const {ok_len})))
        )"#,
        esc = ok_json.replace('"', "\\\"")
    );
    let ok_wasm = wat::parse_str(&ok_wat).expect("ok wat");
    let ok_path = tmp.path().join("nim.wasm");
    fs::write(&ok_path, &ok_wasm).expect("write ok wasm");
    let ok_sha = sha256_hex(&ok_wasm);

    let ok_spec = WasmGrammarPluginSpec {
        language: "nim".to_owned(),
        module_path: ok_path.to_string_lossy().into_owned(),
        sha256: ok_sha,
        max_fuel: 1_000_000,
        max_memory_bytes: 1_048_576,
        timeout_ms: None,
    };
    let runner = WasmGrammarRunner::default();
    let extracted = runner
        .extract(&ok_spec, "main.nim", b"proc main() = discard")
        .expect("valid wasm extract");
    assert_eq!(extracted.nodes.len(), 1);
    assert_eq!(extracted.nodes[0].label, "main");

    // Verify end-to-end CodeIndexer integration with WASM plugin.
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("repo dir");
    fs::write(repo_dir.join("main.nim"), "proc main() = discard\n").expect("write nim");
    let store = Arc::new(
        SqliteContextStore::open(
            SqliteConfig::new(tmp.path().join("code.db")),
            Arc::new(ManualClock::new(1_700_000_000_000)),
        )
        .expect("store"),
    );
    let cfg = CodeIndexConfig::new("nim-repo", &repo_dir)
        .with_wasm_grammar_plugins(vec![ok_spec.clone()]);
    let mut indexer = CodeIndexer::new(
        cfg,
        store,
        TenantScope::new(TenantId::new("acme").expect("tid")),
        Caller::new("tester"),
    );
    let report = indexer.reindex_full().expect("reindex");
    assert_eq!(report.files_reindexed, 1);
    assert!(report.parse_failures.is_empty());
    assert!(
        indexer
            .citations()
            .contains_key("node::nim-repo::main.nim::sym:nim:1:main"),
        "expected WASM plugin citation for main.nim"
    );

    // 2. sha256 mismatch rejected fail-closed.
    let mut bad_sha_spec = ok_spec.clone();
    bad_sha_spec.sha256 = "f".repeat(64);
    assert!(
        runner
            .extract(&bad_sha_spec, "main.zig", b"pub fn main() void {}")
            .unwrap_err()
            .to_string()
            .contains("sha256")
    );

    // 3. Infinite-loop fuel exhaustion trap (`KGR-015`).
    let loop_wasm = wat::parse_str(
        r#"(module
          (memory (export "memory") 1 2)
          (func (export "gap_alloc") (param i32) (result i32) (i32.const 0))
          (func (export "gap_extract") (param i32 i32) (result i64)
            (loop $l (br $l))
            (i64.const 0))
        )"#,
    )
    .expect("loop wat");
    let loop_path = tmp.path().join("loop.wasm");
    fs::write(&loop_path, &loop_wasm).expect("write loop");
    let loop_spec = WasmGrammarPluginSpec {
        language: "zig".to_owned(),
        module_path: loop_path.to_string_lossy().into_owned(),
        sha256: sha256_hex(&loop_wasm),
        max_fuel: 5_000,
        max_memory_bytes: 1_048_576,
        timeout_ms: None,
    };
    assert!(
        runner
            .extract(&loop_spec, "main.zig", b"x")
            .unwrap_err()
            .to_string()
            .contains("fuel")
    );

    // 4. Memory-bomb StoreLimits trap (`KGR-015`).
    let mem_wasm = wat::parse_str(
        r#"(module
          (memory (export "memory") 1 64)
          (func (export "gap_alloc") (param i32) (result i32) (i32.const 0))
          (func (export "gap_extract") (param i32 i32) (result i64)
            (drop (memory.grow (i32.const 40)))
            (i64.const 0))
        )"#,
    )
    .expect("mem wat");
    let mem_path = tmp.path().join("mem.wasm");
    fs::write(&mem_path, &mem_wasm).expect("write mem");
    let mem_spec = WasmGrammarPluginSpec {
        language: "zig".to_owned(),
        module_path: mem_path.to_string_lossy().into_owned(),
        sha256: sha256_hex(&mem_wasm),
        max_fuel: 1_000_000,
        max_memory_bytes: 131_072, // 2 pages
        timeout_ms: None,
    };
    let mem_err = runner
        .extract(&mem_spec, "main.zig", b"x")
        .expect_err("mem trap");
    assert!(mem_err.to_string().contains("trapped"));

    // 5. WASI/host import rejected fail-closed (`KGR-014`).
    let wasi_wasm = wat::parse_str(
        r#"(module
          (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1 2)
          (func (export "gap_alloc") (param i32) (result i32) (i32.const 0))
          (func (export "gap_extract") (param i32 i32) (result i64) (i64.const 0))
        )"#,
    )
    .expect("wasi wat");
    let wasi_path = tmp.path().join("wasi.wasm");
    fs::write(&wasi_path, &wasi_wasm).expect("write wasi");
    let wasi_spec = WasmGrammarPluginSpec {
        language: "zig".to_owned(),
        module_path: wasi_path.to_string_lossy().into_owned(),
        sha256: sha256_hex(&wasi_wasm),
        max_fuel: 1_000_000,
        max_memory_bytes: 1_048_576,
        timeout_ms: None,
    };
    assert!(
        runner
            .extract(&wasi_spec, "main.zig", b"x")
            .unwrap_err()
            .to_string()
            .contains("forbidden import")
    );

    // 6. Oversized output length cap rejected (`KGR-015`).
    let big_wasm = wat::parse_str(
        r#"(module
          (memory (export "memory") 1 2)
          (func (export "gap_alloc") (param i32) (result i32) (i32.const 0))
          (func (export "gap_extract") (param i32 i32) (result i64) (i64.const 99999999))
        )"#,
    )
    .expect("big wat");
    let big_path = tmp.path().join("big.wasm");
    fs::write(&big_path, &big_wasm).expect("write big");
    let big_spec = WasmGrammarPluginSpec {
        language: "zig".to_owned(),
        module_path: big_path.to_string_lossy().into_owned(),
        sha256: sha256_hex(&big_wasm),
        max_fuel: 1_000_000,
        max_memory_bytes: 1_048_576,
        timeout_ms: None,
    };
    assert!(
        runner
            .extract(&big_spec, "main.zig", b"x")
            .unwrap_err()
            .to_string()
            .contains("exceeds cap")
    );
}

// spec: KGR-014, KGR-015, KGR-016
// (ADR-067)
#[cfg(feature = "wasm-grammars")]
#[test]
fn wasm_grammar_pack_reproducible_and_dynamic_extraction() {
    let pack_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/wasm-grammar-pack");
    let manifest_raw = fs::read_to_string(pack_dir.join("manifest.json")).expect("manifest.json");
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).expect("manifest json");
    assert_eq!(manifest["abi"], "gap_wasm_grammar_v1");

    let plugins = manifest["plugins"].as_array().expect("plugins array");
    assert_eq!(plugins.len(), 2);

    let mut specs = Vec::new();
    let runner = WasmGrammarRunner::default();
    for entry in plugins {
        let lang = entry["language"].as_str().expect("language");
        let wat_name = entry["source_wat"].as_str().expect("source_wat");
        let wasm_name = entry["module_file"].as_str().expect("module_file");
        let expected_sha = entry["sha256"].as_str().expect("sha256");
        let expected_size = entry["byte_size"].as_u64().expect("byte_size");
        let max_fuel = entry["max_fuel"].as_u64().expect("max_fuel");
        let max_mem = entry["max_memory_bytes"]
            .as_u64()
            .expect("max_memory_bytes");

        let compiled = wat::parse_file(pack_dir.join(wat_name)).expect("compile wat");
        let on_disk = fs::read(pack_dir.join(wasm_name)).expect("read wasm");
        assert_eq!(
            compiled, on_disk,
            "{wasm_name} must match {wat_name} byte-for-byte"
        );
        assert_eq!(on_disk.len() as u64, expected_size, "{wasm_name} size");
        assert_eq!(sha256_hex(&on_disk), expected_sha, "{wasm_name} sha256");

        let canonical_wasm = fs::canonicalize(pack_dir.join(wasm_name)).expect("canonical wasm");
        specs.push(WasmGrammarPluginSpec {
            language: lang.to_owned(),
            module_path: canonical_wasm.to_string_lossy().into_owned(),
            sha256: expected_sha.to_owned(),
            max_fuel,
            max_memory_bytes: max_mem,
            timeout_ms: Some(1_000),
        });
    }

    let starlark_spec = specs.iter().find(|s| s.language == "starlark").unwrap();
    let scheme_spec = specs.iter().find(|s| s.language == "scheme").unwrap();

    // Dynamic Starlark extraction across two distinct inputs (no hardcoded fixtures).
    let bzl_a = "load(\"//tools:defs.bzl\", \"cc_lib\")\n\ndef build_alpha(ctx):\n    pass\n";
    let g_a = runner
        .extract(starlark_spec, "alpha.bzl", bzl_a.as_bytes())
        .expect("starlark alpha");
    assert_eq!(g_a.nodes.len(), 1);
    assert_eq!(g_a.nodes[0].label, "build_alpha");
    assert_eq!(g_a.nodes[0].start_line, 3);
    assert_eq!(g_a.refs.len(), 1);
    assert_eq!(g_a.refs[0].edge_type, "IMPORTS");
    assert_eq!(g_a.refs[0].target, "//tools:defs.bzl");

    let bzl_b = "def helper_one():\n    pass\n\n\ndef ship_beta(name):\n    pass\n";
    let g_b = runner
        .extract(starlark_spec, "beta.bzl", bzl_b.as_bytes())
        .expect("starlark beta");
    assert_eq!(
        g_b.nodes
            .iter()
            .map(|n| (n.label.as_str(), n.start_line))
            .collect::<Vec<_>>(),
        vec![("helper_one", 1), ("ship_beta", 5)]
    );
    assert!(g_b.refs.is_empty());

    // Dynamic Scheme / Racket extraction across two distinct inputs.
    let scm_a = "(require \"srfi/1\")\n(define answer 42)\n(define (square x) (* x x))\n";
    let s_a = runner
        .extract(scheme_spec, "math.scm", scm_a.as_bytes())
        .expect("scheme math");
    assert_eq!(
        s_a.nodes
            .iter()
            .map(|n| (n.label.as_str(), n.start_line))
            .collect::<Vec<_>>(),
        vec![("answer", 2), ("square", 3)]
    );
    assert_eq!(s_a.refs.len(), 1);
    assert_eq!(s_a.refs[0].edge_type, "IMPORTS");
    assert_eq!(s_a.refs[0].target, "srfi/1");

    let rkt_b = "(require racket/list)\n\n(define (greet-user name) name)\n";
    let s_b = runner
        .extract(scheme_spec, "cli.rkt", rkt_b.as_bytes())
        .expect("racket cli");
    assert_eq!(s_b.nodes.len(), 1);
    assert_eq!(s_b.nodes[0].label, "greet-user");
    assert_eq!(s_b.nodes[0].start_line, 3);
    assert_eq!(s_b.refs.len(), 1);
    assert_eq!(s_b.refs[0].target, "racket/list");

    // End-to-end CodeIndexer discovery for `.bzl`, extensionless `BUILD`, and `.scm`.
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::write(repo_dir.join("BUILD"), "def pkg_target():\n    pass\n").expect("write BUILD");
    fs::write(repo_dir.join("rules.bzl"), bzl_a).expect("write rules.bzl");
    fs::write(repo_dir.join("lib.scm"), scm_a).expect("write lib.scm");
    let store = Arc::new(
        SqliteContextStore::open(
            SqliteConfig::new(tmp.path().join("pack.db")),
            Arc::new(ManualClock::new(1_700_000_000_000)),
        )
        .expect("store"),
    );
    let cfg = CodeIndexConfig::new("pack-repo", &repo_dir).with_wasm_grammar_plugins(specs);
    let mut indexer = CodeIndexer::new(
        cfg,
        store,
        TenantScope::new(TenantId::new("acme").expect("tid")),
        Caller::new("tester"),
    );
    let report = indexer.reindex_full().expect("reindex pack");
    assert_eq!(report.files_reindexed, 3);
    assert!(
        report.parse_failures.is_empty(),
        "unexpected parse failures: {:?}",
        report.parse_failures
    );
}
