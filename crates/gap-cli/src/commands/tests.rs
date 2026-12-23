//! Unit and integration tests for `crates/gap-cli/src/commands` (`OPS-044`, `SEC-072`,
//! `SEC-062`, `SEC-040`, `SEC-102`, `SEC-020`, `SEC-092`, `SEC-093`, `ING-052`, `ING-066`,
//! `RUN-080`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::ids::{TaskId, TenantId};
use gap_models::sha256_hex;
use gap_sec::authz::{DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA};
use gap_store::audit::{AuditChain, AuditEntry, AuditLog, SqliteAuditConfig, SqliteAuditLog};
use gap_store::tasks::sqlite::SqliteTaskStore;
use gap_store::tasks::{TaskEventRecord, TaskRecord, TaskStatus, TaskStore};
use gap_store::{
    BaseScope, Caller, ContextStore, NewNode, NodeType, Provenance, ScopeSpec, SqliteConfig,
    SqliteContextStore,
};
use serde_json::Value;
use tempfile::TempDir;

use super::{EXIT_CONFIG_ERROR, EXIT_NOT_FOUND, EXIT_OK, EXIT_SECURITY_DENIED, run_with_io};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

async fn run_cmd(args: &[&str]) -> (i32, String, String) {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("gap");
    full.extend_from_slice(args);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_io(full, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

// spec: OPS-044
#[tokio::test]
async fn help_and_completions_cover_all_ops_044_commands_and_shells() {
    let (code, stdout, stderr) = run_cmd(&["--help"]).await;
    assert_eq!(code, EXIT_OK, "stderr={stderr}");
    for cmd in [
        "serve",
        "init",
        "doctor",
        "config",
        "models",
        "proposals",
        "snapshot",
        "policy",
        "audit",
        "receipt",
        "calibrate",
        "bench",
        "ingest",
        "tasks",
        "purge",
        "completions",
    ] {
        assert!(stdout.contains(cmd), "missing `{cmd}` in help:\n{stdout}");
    }
    assert!(
        stdout.contains("Exit codes:"),
        "help must document exit codes:\n{stdout}"
    );

    for (shell, expected) in [
        ("bash", "complete -F _gap_completions gap"),
        ("zsh", "#compdef gap"),
        ("fish", "complete -c gap"),
        ("powershell", "Register-ArgumentCompleter"),
    ] {
        let (c_code, c_out, c_err) = run_cmd(&["completions", shell]).await;
        assert_eq!(c_code, EXIT_OK, "shell={shell} err={c_err}");
        assert!(c_out.contains(expected), "shell={shell} out={c_out}");

        let (j_code, j_out, _) = run_cmd(&["--json", "completions", shell]).await;
        assert_eq!(j_code, EXIT_OK);
        let val: Value = serde_json::from_str(&j_out).unwrap();
        assert_eq!(val["shell"], shell);
        assert!(val["script"].as_str().unwrap().contains(expected));
    }
}

// spec: OPS-044, SEC-072, SEC-062, SEC-040, SEC-102, SEC-020
#[tokio::test]
async fn doctor_full_reports_json_checks_including_exec_allowlist_vault_and_egress() {
    let skeleton = repo_root().join("examples/walking-skeleton/gap.toml");
    let (code, stdout, stderr) =
        run_cmd(&["--json", "doctor", "--config", skeleton.to_str().unwrap()]).await;
    assert_eq!(code, EXIT_OK, "stdout={stdout}\nstderr={stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["fail_count"], 0);
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "security.egress_guard" && c["status"] == "ok")
    );
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "security.policy" && c["status"] == "ok")
    );

    // Verify stdio allow-list + 0600 file vault secret posture (`SEC-062`, `SEC-040`)
    let tmp = TempDir::new().unwrap();
    let bin = tmp.path().join("stdio-mcp");
    let bin_bytes = b"#!/bin/sh\necho ok\n";
    fs::write(&bin, bin_bytes).unwrap();
    let bin_sha = sha256_hex(bin_bytes);

    let secret_file = tmp.path().join("upstream.key");
    fs::write(&secret_file, "dummy-token-material\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let toml_path = tmp.path().join("gap.toml");
    fs::write(
        &toml_path,
        format!(
            r#"
profile = "dev"

[[branches]]
id = "stdio_tool"
protocol = "mcp"
[branches.mcp]
transport = "stdio"
command = "{}"
sha256 = "{bin_sha}"

[security]
approval_signing_key_secret = "file://{}"
"#,
            bin.display(),
            secret_file.display()
        ),
    )
    .unwrap();

    // 0644 file secret must cause doctor fail (`SEC-040`)
    let (bad_code, bad_out, _) =
        run_cmd(&["--json", "doctor", "--config", toml_path.to_str().unwrap()]).await;
    #[cfg(unix)]
    {
        assert_eq!(bad_code, EXIT_CONFIG_ERROR);
        let bad_val: Value = serde_json::from_str(&bad_out).unwrap();
        assert!(bad_val["fail_count"].as_u64().unwrap() >= 1);
    }

    // Tighten permissions to 0600 -> allow-list + vault both pass
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (ok_code, ok_out, ok_err) =
        run_cmd(&["--json", "doctor", "--config", toml_path.to_str().unwrap()]).await;
    assert_eq!(ok_code, EXIT_OK, "ok_out={ok_out}\nok_err={ok_err}");
    let ok_val: Value = serde_json::from_str(&ok_out).unwrap();
    assert_eq!(ok_val["fail_count"], 0);
}

// spec: OPS-044, SEC-102
#[tokio::test]
async fn models_verify_and_pull_enforce_sha256_integrity_and_fail_closed_offline() {
    let tmp = TempDir::new().unwrap();
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&cache).unwrap();

    let payload = b"model-weights-v1";
    let digest = sha256_hex(payload);
    let manifest_path = tmp.path().join("manifest.toml");
    fs::write(
        &manifest_path,
        format!(
            r#"
[[model]]
id = "tiny-s1"
url = "https://example.invalid/tiny-s1.safetensors"
sha256 = "{digest}"
size = {}
license = "Apache-2.0"
source_commit = "0000000"
training_data_note = "synthetic test model"
"#,
            payload.len()
        ),
    )
    .unwrap();

    // Missing artifact fails offline pull/verify with EXIT_SECURITY_DENIED (3)
    let (miss_code, miss_out, _) = run_cmd(&[
        "--json",
        "models",
        "pull",
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cache",
        cache.to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_code, EXIT_SECURITY_DENIED);
    assert_eq!(
        serde_json::from_str::<Value>(&miss_out).unwrap()["ok"],
        false
    );

    // Populate matching cache artifact -> verify succeeds
    fs::write(cache.join("tiny-s1.safetensors"), payload).unwrap();
    let (ok_code, ok_out, _) = run_cmd(&[
        "--json",
        "models",
        "verify",
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cache",
        cache.to_str().unwrap(),
    ])
    .await;
    assert_eq!(ok_code, EXIT_OK);
    assert_eq!(serde_json::from_str::<Value>(&ok_out).unwrap()["ok"], true);

    // Unknown model ID -> EXIT_NOT_FOUND (4)
    let (nf_code, _, _) = run_cmd(&[
        "--json",
        "models",
        "verify",
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cache",
        cache.to_str().unwrap(),
        "--id",
        "missing-model",
    ])
    .await;
    assert_eq!(nf_code, EXIT_NOT_FOUND);
}

// spec: OPS-044, ING-052, RUN-007
#[tokio::test]
async fn snapshot_show_diff_and_rollback_work_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let before_json = tmp.path().join("before.json");
    let after_json = tmp.path().join("after.json");
    fs::write(
        &before_json,
        r#"{"generation":1,"branches":[{"id":"shop","protocol":"REST","trust":"T1","operations":[{"name":"getItem","sdl":"getItem: String","side_effect":"NONE"}]}]}"#,
    )
    .unwrap();
    fs::write(
        &after_json,
        r#"{"generation":2,"branches":[{"id":"shop","protocol":"REST","trust":"T1","operations":[{"name":"getItem","sdl":"getItem: String","side_effect":"NONE"},{"name":"listItems","sdl":"listItems: [String]","side_effect":"NONE"}]}]}"#,
    )
    .unwrap();

    let (show_code, show_out, _) = run_cmd(&[
        "--json",
        "snapshot",
        "show",
        "--config",
        before_json.to_str().unwrap(),
    ])
    .await;
    assert_eq!(show_code, EXIT_OK);
    let show_val: Value = serde_json::from_str(&show_out).unwrap();
    assert_eq!(show_val["branch_count"], 1);
    assert_eq!(show_val["operation_count"], 1);

    let (diff_code, diff_out, _) = run_cmd(&[
        "--json",
        "snapshot",
        "diff",
        "--before",
        before_json.to_str().unwrap(),
        "--after",
        after_json.to_str().unwrap(),
    ])
    .await;
    assert_eq!(diff_code, EXIT_OK);
    let diff_val: Value = serde_json::from_str(&diff_out).unwrap();
    assert_eq!(diff_val["operations"].as_array().unwrap().len(), 1);

    let (rb_code, _rb_out, rb_err) = run_cmd(&[
        "--json",
        "snapshot",
        "rollback",
        "--to",
        "1",
        "--before",
        "2",
        "--reason",
        "regression test",
    ])
    .await;
    assert_eq!(rb_code, EXIT_CONFIG_ERROR, "err={rb_err}");
    assert!(rb_err.contains("admin endpoint"), "err={rb_err}");
}

// spec: OPS-044, SEC-020
#[tokio::test]
async fn policy_check_and_reload_validate_and_reject_invalid_cedar() {
    let tmp = TempDir::new().unwrap();
    let pdir = tmp.path().join("policies");
    fs::create_dir_all(&pdir).unwrap();
    fs::write(pdir.join("schema.cedarschema"), DEFAULT_CEDAR_SCHEMA).unwrap();
    fs::write(pdir.join("default.cedar"), DEFAULT_CEDAR_POLICIES).unwrap();

    let (chk_code, chk_out, chk_err) =
        run_cmd(&["--json", "policy", "check", "--dir", pdir.to_str().unwrap()]).await;
    assert_eq!(chk_code, EXIT_OK, "err={chk_err}");
    let chk_val: Value = serde_json::from_str(&chk_out).unwrap();
    assert_eq!(chk_val["ok"], true);

    let (rel_code, _rel_out, rel_err) = run_cmd(&[
        "--json",
        "policy",
        "reload",
        "--dir",
        pdir.to_str().unwrap(),
    ])
    .await;
    assert_eq!(rel_code, EXIT_CONFIG_ERROR, "err={rel_err}");
    assert!(rel_err.contains("admin endpoint"), "err={rel_err}");

    // Corrupt Cedar syntax -> EXIT_SECURITY_DENIED (3)
    fs::write(pdir.join("broken.cedar"), "permit(not_valid_syntax").unwrap();
    let (bad_code, _, _) =
        run_cmd(&["--json", "policy", "check", "--dir", pdir.to_str().unwrap()]).await;
    assert_eq!(bad_code, EXIT_SECURITY_DENIED);
}

// spec: OPS-044, SEC-092, SEC-093
#[tokio::test]
async fn audit_verify_and_export_prov_jsonld_succeed_on_sqlite_chain() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");
    {
        let log = SqliteAuditLog::open(SqliteAuditConfig::file(&db_path)).unwrap();
        let entry = AuditEntry {
            ts: SystemClock.now_timestamp(),
            actor_chain: vec!["user:alice".to_owned(), "agent:planner".to_owned()],
            action: "snapshot.publish".to_owned(),
            resource: "snapshot:g2".to_owned(),
            decision: "ALLOW".to_owned(),
            details_json: r#"{"generation":2}"#.to_owned(),
        };
        log.append_chain(&AuditChain::System, &entry).unwrap();
    }

    let (v_code, v_out, v_err) = run_cmd(&[
        "--json",
        "audit",
        "verify",
        "--db",
        db_path.to_str().unwrap(),
        "--nightly",
    ])
    .await;
    assert_eq!(v_code, EXIT_OK, "err={v_err}");
    assert_eq!(serde_json::from_str::<Value>(&v_out).unwrap()["ok"], true);

    let (e_code, e_out, e_err) = run_cmd(&[
        "audit",
        "export",
        "--db",
        db_path.to_str().unwrap(),
        "--format",
        "prov-jsonld",
    ])
    .await;
    assert_eq!(e_code, EXIT_OK, "err={e_err}");
    let prov: Value = serde_json::from_str(&e_out).unwrap();
    assert!(prov.get("@context").is_some());
    assert!(!prov["@graph"].as_array().unwrap().is_empty());
}

// spec: OPS-044, RUN-080, ING-066, ING-010
#[tokio::test]
async fn ingest_tasks_purge_bench_and_serve_check_only_execute_cleanly() {
    let skeleton = repo_root().join("examples/walking-skeleton/gap.toml");
    let (srv_code, srv_out, srv_err) = run_cmd(&[
        "--json",
        "serve",
        "--config",
        skeleton.to_str().unwrap(),
        "--check-only",
    ])
    .await;
    assert_eq!(srv_code, EXIT_OK, "err={srv_err}");
    assert_eq!(serde_json::from_str::<Value>(&srv_out).unwrap()["ok"], true);

    let (ing_code, ing_out, ing_err) = run_cmd(&[
        "--json",
        "ingest",
        "once",
        "--config",
        skeleton.to_str().unwrap(),
    ])
    .await;
    assert_eq!(ing_code, EXIT_OK, "err={ing_err}");
    let ing_val: Value = serde_json::from_str(&ing_out).unwrap();
    assert_eq!(ing_val["extracted"].as_array().unwrap().len(), 1);

    let (b_code, b_out, _) = run_cmd(&["--json", "bench", "--iterations", "2"]).await;
    assert_eq!(b_code, EXIT_OK);
    assert_eq!(serde_json::from_str::<Value>(&b_out).unwrap()["ok"], true);

    // Durable tasks list/show/cancel
    let tmp = TempDir::new().unwrap();
    let tasks_db = tmp.path().join("tasks.db");
    let tid = TenantId::new("acme").unwrap();
    let task_id = TaskId::new_v7();
    let now = Timestamp::UNIX_EPOCH;
    {
        let store = SqliteTaskStore::open(&tasks_db).unwrap();
        let rec = TaskRecord {
            task_id,
            status: TaskStatus::Working,
            payload_json: r#"{"step":1}"#.to_owned(),
            lease_owner: Some("worker-1".to_owned()),
            lease_expires_at: None,
            updated_at: now,
        };
        let ev = TaskEventRecord {
            task_id,
            seq: 1,
            status: TaskStatus::Working,
            payload_json: "{}".to_owned(),
            emitted_at: now,
        };
        store.put_task(&tid.scope(), &rec, &ev).unwrap();
    }

    let (tl_code, tl_out, _) = run_cmd(&[
        "--json",
        "tasks",
        "list",
        "--db",
        tasks_db.to_str().unwrap(),
        "--tenant",
        "acme",
    ])
    .await;
    assert_eq!(tl_code, EXIT_OK);
    assert_eq!(
        serde_json::from_str::<Value>(&tl_out).unwrap()["tasks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let task_id_str = task_id.to_string();
    let (tc_code, tc_out, tc_err) = run_cmd(&[
        "--json",
        "tasks",
        "cancel",
        &task_id_str,
        "--db",
        tasks_db.to_str().unwrap(),
        "--tenant",
        "acme",
    ])
    .await;
    assert_eq!(tc_code, EXIT_OK, "err={tc_err}");
    assert_eq!(
        serde_json::from_str::<Value>(&tc_out).unwrap()["status"],
        "CANCELED"
    );

    // Purge expired ephemeral context node (`ING-066`)
    let ctx_db = tmp.path().join("state.db");
    {
        let clock = Arc::new(gap_core::clock::ManualClock::new(10_000));
        let store = SqliteContextStore::open(SqliteConfig::new(&ctx_db), clock).unwrap();
        let caller = Caller::new("alice");
        store
            .put_node(
                &tid.scope(),
                &caller,
                NewNode {
                    id: None,
                    node_type: NodeType::new("Note").unwrap(),
                    scope: ScopeSpec::Ephemeral {
                        base: BaseScope::Global,
                        expires_at: Some(Timestamp::from_unix_millis(20_000).unwrap()),
                    },
                    label: "old note".to_owned(),
                    summary: Some("expired".to_owned()),
                    props: serde_json::Map::new(),
                    provenance: Provenance::new("cli-test"),
                },
            )
            .unwrap();
    }

    let (p_code, p_out, p_err) =
        run_cmd(&["--json", "purge", "--db", ctx_db.to_str().unwrap()]).await;
    assert_eq!(p_code, EXIT_OK, "err={p_err}");
    let p_val: Value = serde_json::from_str(&p_out).unwrap();
    assert_eq!(p_val["purged_ephemeral_nodes"], 1);
}

// spec: REC-010, REC-002, REC-004
#[tokio::test]
async fn receipt_help_pubkey_export_and_verify_cli_contract() {
    use gap_sec::audit::{
        ActorPrincipalKind, AnchorProof, AuditAnchorV2, ExecutionReceipt, ReceiptBranchBinding,
        ReceiptCredentialSubject, ReceiptDecision, UnsignedExecutionReceipt,
        build_merkle_inclusion, compute_chain_commitment, decode_ed25519_pubkey_auto,
        pseudonymize_actor_id, sign_execution_receipt,
    };
    use gap_sec::crypto::{Ed25519SigningKey, blake3_hash, hex_decode, hex_encode};

    // Help subcommands succeed with exit 0
    for args in [
        &["receipt", "--help"][..],
        &["receipt", "verify", "--help"][..],
        &["receipt", "pubkey", "--help"][..],
        &["receipt", "pubkey", "export", "--help"][..],
    ] {
        let (code, stdout, stderr) = run_cmd(args).await;
        assert_eq!(code, EXIT_OK, "args={args:?} stderr={stderr}");
        assert!(!stdout.trim().is_empty());
    }

    // Missing config returns EXIT_NOT_FOUND (4)
    let tmp = TempDir::new().unwrap();
    let missing_cfg = tmp.path().join("missing-gap.toml");
    let (miss_cfg_code, _, _) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        missing_cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_cfg_code, EXIT_NOT_FOUND);

    // Default config without signing_key_secret auto-creates <state_dir>/receipt-signing.key (0o600)
    let ws1 = tmp.path().join("ws1");
    fs::create_dir_all(&ws1).unwrap();
    let cfg1 = ws1.join("gap.toml");
    fs::write(
        &cfg1,
        r#"
profile = "prod"
[storage]
sqlite_path = ".gap/state.db"
[audit]
key_id = "gw-test-k1"
"#,
    )
    .unwrap();

    let (pem_code, pem_out, pem_err) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg1.to_str().unwrap(),
        "--format",
        "pem",
    ])
    .await;
    assert_eq!(pem_code, EXIT_OK, "stderr={pem_err}");
    assert!(pem_out.starts_with("-----BEGIN PUBLIC KEY-----"));
    let vk1 = decode_ed25519_pubkey_auto(&pem_out).unwrap();

    let key_file = ws1.join(".gap/receipt-signing.key");
    assert!(key_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Second workspace generates a distinct CSPRNG key (not deterministic)
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(&ws2).unwrap();
    let cfg2 = ws2.join("gap.toml");
    fs::write(&cfg2, "profile = \"prod\"\n").unwrap();
    let (pem2_code, pem2_out, _) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg2.to_str().unwrap(),
    ])
    .await;
    assert_eq!(pem2_code, EXIT_OK);
    let vk2 = decode_ed25519_pubkey_auto(&pem2_out).unwrap();
    assert_ne!(vk1.as_bytes(), vk2.as_bytes());

    // Exporting again from ws1 reads the same persisted key and emits matching JWK with kid
    let jwk_out_path = tmp.path().join("exported.jwk");
    let (jwk_code, jwk_stdout, jwk_err) = run_cmd(&[
        "--json",
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg1.to_str().unwrap(),
        "--format",
        "jwk",
        "--out",
        jwk_out_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(jwk_code, EXIT_OK, "stderr={jwk_err}");
    let jwk_status: Value = serde_json::from_str(&jwk_stdout).unwrap();
    assert_eq!(jwk_status["ok"], true);
    let jwk_raw = fs::read_to_string(&jwk_out_path).unwrap();
    let jwk_val: Value = serde_json::from_str(&jwk_raw).unwrap();
    assert_eq!(jwk_val["kty"], "OKP");
    assert_eq!(jwk_val["crv"], "Ed25519");
    assert_eq!(jwk_val["kid"], "gw-test-k1");
    assert_eq!(
        decode_ed25519_pubkey_auto(&jwk_raw).unwrap().as_bytes(),
        vk1.as_bytes()
    );

    // Sign a receipt using the persisted seed and verify with both PEM & JWK + anchor
    let seed_hex = fs::read_to_string(&key_file).unwrap();
    let seed_vec = hex_decode(seed_hex.trim()).unwrap();
    let seed: [u8; 32] = seed_vec.try_into().unwrap();
    let sk = Ed25519SigningKey::from_seed(seed).unwrap();
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).unwrap();
    let chain_comm = compute_chain_commitment(b"tenant-salt", "tenant:acme");
    let leaf0 = blake3_hash(b"rec-1");
    let leaf1 = blake3_hash(b"rec-2");
    let (root, inclusion) = build_merkle_inclusion(&[leaf0, leaf1], 1).unwrap();
    let anchor =
        AuditAnchorV2::sign(ts, chain_comm, None, root, 10, leaf1, 11, "gw-test-k1", &sk).unwrap();
    let spec_hex = hex_encode(&blake3_hash(b"spec"));
    let pol_hex = hex_encode(&blake3_hash(b"policy"));
    let unsigned = UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.example.com".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:req-cli-1".to_owned(),
            audit_chain_commitment: hex_encode(&chain_comm),
            request_id: "req-cli-1".to_owned(),
            snapshot_generation: 42,
            branch_set_hash: hex_encode(&blake3_hash(b"bset")),
            plan_hash: hex_encode(&blake3_hash(b"plan")),
            policy_version_u64: 9_007_199_254_740_993,
            policy_version_hex: pol_hex.clone(),
            decision: ReceiptDecision::Allow,
            actor_chain: vec![pseudonymize_actor_id(
                ActorPrincipalKind::Human,
                "alice@example.com",
                b"salt",
            )],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "kb".to_owned(),
                trust_tier: "T1".to_owned(),
                spec_hash: spec_hex.clone(),
                pinned_desc_hash: hex_encode(&blake3_hash(b"desc")),
                operation_id: "kb.search".to_owned(),
                operation_desc_hash: hex_encode(&blake3_hash(b"op")),
            }],
            args_hash: hex_encode(&blake3_hash(b"args")),
            result_hash: hex_encode(&blake3_hash(b"res")),
            taint_summary: None,
            audit_seq: 11,
            audit_prev_hash: hex_encode(&leaf0),
            audit_record_hash: hex_encode(&leaf1),
            anchor_proof: Some(AnchorProof::new(anchor.clone(), inclusion)),
            sub_receipts: None,
        },
    };
    let receipt: ExecutionReceipt = sign_execution_receipt(
        unsigned,
        &sk,
        "did:web:gateway.example.com#gw-test-k1",
        ts,
        None,
    )
    .unwrap();

    let rcp_path = tmp.path().join("receipt.json");
    let pem_path = tmp.path().join("pub.pem");
    let anchor_path = tmp.path().join("anchor.json");
    fs::write(&rcp_path, receipt.to_json_string().unwrap()).unwrap();
    fs::write(&pem_path, &pem_out).unwrap();
    fs::write(&anchor_path, anchor.to_json_string_camel().unwrap()).unwrap();

    let (v_code, v_out, v_err) = run_cmd(&[
        "--json",
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        anchor_path.to_str().unwrap(),
        "--require-anchor",
        "--expected-spec-hash",
        &spec_hex,
        "--expected-policy-version",
        &pol_hex,
    ])
    .await;
    assert_eq!(v_code, EXIT_OK, "out={v_out}\nerr={v_err}");
    let v_val: Value = serde_json::from_str(&v_out).unwrap();
    assert_eq!(v_val["ok"], true);
    assert_eq!(v_val["valid"], true);
    assert_eq!(v_val["anchor_verified"], true);
    assert_eq!(v_val["policy_version_u64"], "9007199254740993");
    assert_eq!(v_val["branches_count"], 1);
}

// spec: SEC-040, REC-010
#[cfg(unix)]
#[tokio::test]
async fn receipt_pubkey_export_rejects_insecure_permissions_and_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_perm");
    let state_dir = ws.join(".gap");
    fs::create_dir_all(&state_dir).unwrap();
    let cfg = ws.join("gap.toml");
    fs::write(
        &cfg,
        r#"
profile = "prod"
[storage]
sqlite_path = ".gap/state.db"
"#,
    )
    .unwrap();

    // First export creates `.gap/receipt-signing.key` with 0600.
    let (ok_code, _, ok_err) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(ok_code, EXIT_OK, "stderr={ok_err}");

    let key_file = state_dir.join("receipt-signing.key");
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();

    let (wide_code, _, wide_err) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(
        wide_code, EXIT_CONFIG_ERROR,
        "expected permission error, got: {wide_err}"
    );
    assert!(
        wide_err.contains("0600") || wide_err.contains("insecure permissions"),
        "stderr={wide_err}"
    );

    // Restoring 0600 recovers cleanly; symlinks must still be rejected.
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    let (fixed_code, _, fixed_err) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(fixed_code, EXIT_OK, "stderr={fixed_err}");

    let real_key = state_dir.join("real.key");
    fs::rename(&key_file, &real_key).unwrap();
    std::os::unix::fs::symlink(&real_key, &key_file).unwrap();
    let (sym_code, _, sym_err) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(sym_code, EXIT_CONFIG_ERROR, "stderr={sym_err}");
}

// spec: GQLX-008
// spec: ING-010
// spec: ING-012
#[tokio::test]
async fn ingest_prisma_emits_sql_config_candidate_joins_and_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let schema_path = tmp.path().join("schema.prisma");
    let schema_src = r#"
datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model Account {
  id    String  @id @default(uuid()) @db.Uuid
  slug  String  @unique
  items Item[]

  @@map("accounts")
}

model Item {
  id        Int     @id @default(autoincrement())
  tenantId  String  @map("tenant_id") @db.Uuid
  accountId String  @map("account_id") @db.Uuid
  account   Account @relation(fields: [accountId], references: [id])

  @@map("items")
}
"#;
    fs::write(&schema_path, schema_src).unwrap();

    // JSON output path with branch + tenant options.
    let (code, stdout, stderr) = run_cmd(&[
        "--json",
        "ingest",
        "prisma",
        "--schema",
        schema_path.to_str().unwrap(),
        "--branch",
        "crm-sql",
        "--tenant",
        "acme",
    ])
    .await;
    assert_eq!(code, EXIT_OK, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["dialect"].as_str(), None); // stored under sql_config & branch_proposal
    assert_eq!(val["sql_config"]["dialect"], "postgres");
    assert_eq!(val["sql_config"]["connector_id"], "prisma-crm-sql");
    assert_eq!(val["branch_proposal"]["branch_id"], "crm-sql");
    assert_eq!(val["branch_proposal"]["tenant_id"], "acme");
    assert!(
        val["tenant_aware_tables"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "items")
    );
    assert!(
        val["candidate_joins"].as_array().unwrap().iter().any(|j| {
            j["from_type"] == "Item"
                && j["from_field"] == "account_id"
                && j["to_type"] == "Account"
                && j["to_field"] == "id"
                && j["evidence"] == "Fk"
        }),
        "expected FK CandidateJoin in JSON output: {val}"
    );

    // Human summary output path.
    let (h_code, h_out, h_err) = run_cmd(&[
        "ingest",
        "prisma",
        "--schema",
        schema_path.to_str().unwrap(),
        "--dialect",
        "sqlite",
    ])
    .await;
    assert_eq!(h_code, EXIT_OK, "stderr={h_err}");
    assert!(h_out.contains("dialect=sqlite"), "stdout={h_out}");
    assert!(h_out.contains("table `items`"), "stdout={h_out}");
    assert!(
        h_out.contains("join Item.account_id -> Account.id"),
        "stdout={h_out}"
    );

    // Missing schema file returns EXIT_NOT_FOUND (4).
    let missing_path = tmp.path().join("does_not_exist.prisma");
    let (m_code, _, m_err) = run_cmd(&[
        "--json",
        "ingest",
        "prisma",
        "--schema",
        missing_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(m_code, EXIT_NOT_FOUND, "stderr={m_err}");
    let m_val: Value = serde_json::from_str(&m_err).unwrap();
    assert_eq!(m_val["exit_code"], EXIT_NOT_FOUND);

    // Malformed PSL returns EXIT_CONFIG_ERROR (2).
    let bad_path = tmp.path().join("broken.prisma");
    fs::write(&bad_path, "model Broken {\n  id Int @id\n").unwrap();
    let (b_code, _, b_err) = run_cmd(&[
        "--json",
        "ingest",
        "prisma",
        "--schema",
        bad_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(b_code, EXIT_CONFIG_ERROR, "stderr={b_err}");
    let b_val: Value = serde_json::from_str(&b_err).unwrap();
    assert_eq!(b_val["exit_code"], EXIT_CONFIG_ERROR);
}

// spec: REC-011
// ADR-041
#[tokio::test]
async fn receipt_pqc_pubkey_export_and_verify_hybrid_roundtrip() {
    use gap_sec::audit::{
        ActorPrincipalKind, ReceiptBranchBinding, ReceiptCredentialSubject, ReceiptDecision,
        UnsignedExecutionReceipt, pseudonymize_actor_id, sign_execution_receipt_hybrid,
    };
    use gap_sec::crypto::{Ed25519SigningKey, MlDsa65SigningKey, blake3_hash, hex_encode};

    let tmp = TempDir::new().unwrap();
    let pqc_seed = [0x42_u8; 32];
    let pqc_seed_path = tmp.path().join("pqc.seed");
    fs::write(&pqc_seed_path, format!("{}\n", hex_encode(&pqc_seed))).unwrap();
    let pqc_jwk_path = tmp.path().join("pqc.jwk");

    let (e_code, _e_out, e_err) = run_cmd(&[
        "receipt",
        "pubkey",
        "export",
        "--pqc",
        "--key",
        pqc_seed_path.to_str().unwrap(),
        "--kid",
        "gw-pqc-cli",
        "--out",
        pqc_jwk_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(e_code, EXIT_OK, "stderr={e_err}");
    let exported_jwk = fs::read_to_string(&pqc_jwk_path).unwrap();
    assert!(exported_jwk.contains("ML-DSA-65"));

    let ed_sk = Ed25519SigningKey::from_seed([0x24_u8; 32]).unwrap();
    let ed_vk = ed_sk.verifying_key().unwrap();
    let ed_pem = gap_sec::audit::encode_ed25519_spki_pem(&ed_vk);
    let ed_pem_path = tmp.path().join("ed.pem");
    fs::write(&ed_pem_path, ed_pem).unwrap();

    let pqc_sk = MlDsa65SigningKey::from_seed(&pqc_seed);
    let ts: Timestamp = "2026-12-06T09:05:00Z".parse().unwrap();
    let pol_hex = hex_encode(&blake3_hash(b"pol"));
    let unsigned = UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aaee".to_owned()),
        issuer: "did:web:gateway.example.com".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:req-cli-pqc".to_owned(),
            audit_chain_commitment: hex_encode(&blake3_hash(b"chain")),
            request_id: "req-cli-pqc".to_owned(),
            snapshot_generation: 7,
            branch_set_hash: hex_encode(&blake3_hash(b"bset")),
            plan_hash: hex_encode(&blake3_hash(b"plan")),
            policy_version_u64: 7,
            policy_version_hex: pol_hex,
            decision: ReceiptDecision::Allow,
            actor_chain: vec![pseudonymize_actor_id(
                ActorPrincipalKind::Agent,
                "agent-1",
                b"salt",
            )],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "kb".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: hex_encode(&blake3_hash(b"spec")),
                pinned_desc_hash: hex_encode(&blake3_hash(b"desc")),
                operation_id: "kb.search".to_owned(),
                operation_desc_hash: hex_encode(&blake3_hash(b"op")),
            }],
            args_hash: hex_encode(&blake3_hash(b"args")),
            result_hash: hex_encode(&blake3_hash(b"res")),
            taint_summary: None,
            audit_seq: 1,
            audit_prev_hash: "0".repeat(64),
            audit_record_hash: hex_encode(&blake3_hash(b"rec")),
            anchor_proof: None,
            sub_receipts: None,
        },
    };
    let hybrid = sign_execution_receipt_hybrid(
        unsigned,
        &ed_sk,
        &pqc_sk,
        "did:web:gateway.example.com#ed",
        "did:web:gateway.example.com#pq",
        ts,
        None,
    )
    .unwrap();
    let rcp_path = tmp.path().join("hybrid_receipt.json");
    fs::write(&rcp_path, hybrid.to_json_string().unwrap()).unwrap();

    let (v_code, v_out, v_err) = run_cmd(&[
        "--json",
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        ed_pem_path.to_str().unwrap(),
        "--pqc-pubkey",
        pqc_jwk_path.to_str().unwrap(),
        "--require-pqc",
    ])
    .await;
    assert_eq!(v_code, EXIT_OK, "out={v_out}\nerr={v_err}");
    let v_val: Value = serde_json::from_str(&v_out).unwrap();
    assert_eq!(v_val["ok"], true);
    assert_eq!(v_val["valid"], true);
    assert_eq!(v_val["pqc_verified"], true);
}

// spec: OPS-044, ING-036, ING-037
#[tokio::test]
async fn doctor_json_validates_ingest_enricher_and_vault_posture() {
    let tmp = TempDir::new().unwrap();
    let heur_cfg = tmp.path().join("heuristic.toml");
    fs::write(
        &heur_cfg,
        r#"
profile = "dev"

[ingest.enricher]
provider = "heuristic"
"#,
    )
    .unwrap();

    let (h_code, h_out, h_err) =
        run_cmd(&["--json", "doctor", "--config", heur_cfg.to_str().unwrap()]).await;
    assert_eq!(h_code, EXIT_OK, "out={h_out}\nerr={h_err}");
    let h_val: Value = serde_json::from_str(&h_out).unwrap();
    assert_eq!(h_val["fail_count"], 0);
    let h_checks = h_val["checks"].as_array().unwrap();
    assert!(
        h_checks
            .iter()
            .any(|c| c["id"] == "ingest.enricher" && c["status"] == "ok"),
        "expected ok ingest.enricher check: {h_out}"
    );

    let key_file = tmp.path().join("enricher.key");
    fs::write(&key_file, "local-enricher-secret-123\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let local_oai_cfg = tmp.path().join("local_oai.toml");
    fs::write(
        &local_oai_cfg,
        format!(
            r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:14b"
api_key_secret = "file://{}"
allow_insecure_http = true
"#,
            key_file.display()
        ),
    )
    .unwrap();

    let (l_code, l_out, l_err) = run_cmd(&[
        "--json",
        "doctor",
        "--config",
        local_oai_cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(l_code, EXIT_OK, "out={l_out}\nerr={l_err}");
    let l_val: Value = serde_json::from_str(&l_out).unwrap();
    assert_eq!(l_val["fail_count"], 0);
    let l_checks = l_val["checks"].as_array().unwrap();
    let enr_chk = l_checks
        .iter()
        .find(|c| c["id"] == "ingest.enricher")
        .expect("ingest.enricher check present");
    assert_eq!(enr_chk["status"], "warn");
    assert!(
        enr_chk["message"]
            .as_str()
            .unwrap()
            .contains("allow_insecure_http=true"),
        "expected allow_insecure_http notice: {enr_chk}"
    );
    assert!(l_checks.iter().any(|c| {
        c["id"] == "security.vault.ingest.enricher.api_key_secret" && c["status"] == "ok"
    }));

    // Unresolvable/insecure file secret must fail closed on `ingest.enricher`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
        let (bad_sec_code, bad_sec_out, _) = run_cmd(&[
            "--json",
            "doctor",
            "--config",
            local_oai_cfg.to_str().unwrap(),
        ])
        .await;
        assert_eq!(bad_sec_code, EXIT_CONFIG_ERROR);
        let bad_sec_val: Value = serde_json::from_str(&bad_sec_out).unwrap();
        assert!(
            bad_sec_val["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == "ingest.enricher" && c["status"] == "fail")
        );
    }

    // Cloud cleartext `http://` must fail closed even with allow_cloud_enrichment + allow_insecure_http.
    let cloud_http_cfg = tmp.path().join("cloud_http.toml");
    fs::write(
        &cloud_http_cfg,
        r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://api.openai.com/v1"
model = "gpt-4o-mini"
allow_cloud_enrichment = true
allow_insecure_http = true
"#,
    )
    .unwrap();
    let (ch_code, ch_out, _) = run_cmd(&[
        "--json",
        "doctor",
        "--config",
        cloud_http_cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(ch_code, EXIT_CONFIG_ERROR);
    let ch_val: Value = serde_json::from_str(&ch_out).unwrap();
    assert!(
        ch_val["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "ingest.enricher" && c["status"] == "fail"),
        "cloud http:// must fail closed: {ch_out}"
    );
}

fn spawn_sync_loopback_openai_server(
    response_body: String,
    expected_calls: usize,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    std::thread::JoinHandle<()>,
) {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    let handle = std::thread::spawn(move || {
        for _ in 0..expected_calls {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut raw = Vec::new();
            let mut buf = [0_u8; 4096];
            let mut header_end = None;
            let mut content_len = 0_usize;
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr_str = String::from_utf8_lossy(&raw[..pos + 4]);
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
                if let Some(h_end) = header_end
                    && raw.len() >= h_end + content_len
                {
                    break;
                }
            }
            seen_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&raw).into_owned());

            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
        }
    });

    (addr, seen, handle)
}

// spec: ING-030, ING-036, OPS-044
#[tokio::test]
async fn ingest_once_json_supports_heuristic_and_live_loopback_openai_compatible() {
    let tmp = TempDir::new().unwrap();
    let spec_src = repo_root().join("examples/walking-skeleton/shop.openapi.json");
    let spec_dst = tmp.path().join("shop.openapi.json");
    fs::copy(&spec_src, &spec_dst).unwrap();

    // 1. Heuristic enricher via gap.toml (JSON + human summary).
    let heur_toml = tmp.path().join("heuristic.toml");
    fs::write(
        &heur_toml,
        r#"
profile = "dev"

[ingest.enricher]
provider = "heuristic"

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
"#,
    )
    .unwrap();

    let (h_code, h_out, h_err) = run_cmd(&[
        "--json",
        "ingest",
        "once",
        "--config",
        heur_toml.to_str().unwrap(),
    ])
    .await;
    assert_eq!(h_code, EXIT_OK, "out={h_out}\nerr={h_err}");
    let h_val: Value = serde_json::from_str(&h_out).unwrap();
    assert_eq!(h_val["ok"], true);
    assert_eq!(h_val["enrichment_provider"], "heuristic");
    let h_item = &h_val["extracted"][0];
    assert_eq!(h_item["enrichment_provider"], "heuristic");
    assert_eq!(h_item["enrichment_status"], "complete");
    assert_eq!(h_item["enrichment_label"], "complete");
    assert!(h_item["synopses_count"].as_u64().unwrap() >= 4);
    assert!(h_item["semantic_joins_count"].as_u64().unwrap() >= 1);
    assert_eq!(h_item["auto_activate_allowed"], true);
    assert_eq!(h_item["enrichment_warnings"].as_array().unwrap().len(), 0);

    let (hs_code, hs_out, hs_err) =
        run_cmd(&["ingest", "once", "--config", heur_toml.to_str().unwrap()]).await;
    assert_eq!(hs_code, EXIT_OK, "err={hs_err}");
    assert!(hs_out.contains("enrichment_provider=heuristic"));
    assert!(hs_out.contains("enrichment_status=complete"));
    assert!(hs_out.contains("enrichment_label=complete"));
    assert!(hs_out.contains("synopses_count="));
    assert!(hs_out.contains("semantic_joins_count="));
    assert!(hs_out.contains("auto_activate_allowed=true"));

    // 2. Live loopback `openai_compatible` endpoint with 0600 file:// secret (plus --spec override).
    let api_key_path = tmp.path().join("cli_oai.key");
    let cli_canary = "cli-loopback-bearer-canary-2468";
    fs::write(&api_key_path, format!("{cli_canary}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&api_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let payload = serde_json::json!({
        "choices": [{
            "message": {
                "content": serde_json::json!({
                    "synopses": { "orders": "Lists shop orders for customers." },
                    "candidate_joins": [{
                        "from_type": "Order",
                        "from_field": "customer_id",
                        "to_type": "Customer",
                        "to_field": "id",
                        "cardinality": "MANY_TO_ONE",
                        "confidence": 0.95,
                        "rationale": "Order.customer_id references Customer.id."
                    }]
                }).to_string()
            }
        }]
    })
    .to_string();
    let (addr, seen_reqs, srv_handle) = spawn_sync_loopback_openai_server(payload, 2);

    let oai_toml = tmp.path().join("oai.toml");
    fs::write(
        &oai_toml,
        format!(
            r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "qwen2.5-coder:14b"
api_key_secret = "file://{}"
allow_insecure_http = true

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
"#,
            addr.port(),
            api_key_path.display()
        ),
    )
    .unwrap();

    let (o_code, o_out, o_err) = run_cmd(&[
        "--json",
        "ingest",
        "once",
        "--config",
        oai_toml.to_str().unwrap(),
    ])
    .await;
    assert_eq!(o_code, EXIT_OK, "out={o_out}\nerr={o_err}");
    let o_val: Value = serde_json::from_str(&o_out).unwrap();
    let o_item = &o_val["extracted"][0];
    assert_eq!(o_item["enrichment_provider"], "openai_compatible");
    assert_eq!(o_item["enrichment_status"], "complete");
    assert_eq!(o_item["enrichment_label"], "complete");
    assert_eq!(o_item["synopses_count"], 1);
    assert_eq!(o_item["semantic_joins_count"], 1);
    assert_eq!(o_item["auto_activate_allowed"], true);

    // Passing --spec alongside an existing --config file also runs configured enrichment.
    let (sp_code, sp_out, sp_err) = run_cmd(&[
        "--json",
        "ingest",
        "once",
        "--config",
        oai_toml.to_str().unwrap(),
        "--spec",
        spec_dst.to_str().unwrap(),
    ])
    .await;
    assert_eq!(sp_code, EXIT_OK, "out={sp_out}\nerr={sp_err}");
    let sp_val: Value = serde_json::from_str(&sp_out).unwrap();
    assert_eq!(
        sp_val["extracted"][0]["enrichment_provider"],
        "openai_compatible"
    );
    assert_eq!(sp_val["extracted"][0]["enrichment_status"], "complete");

    srv_handle.join().unwrap();
    {
        let reqs = seen_reqs.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].contains(&format!("Bearer {cli_canary}")));
        assert!(reqs[0].contains("<untrusted_branch_data>"));
    }

    // 3. Standalone `gap ingest once --spec <path>` (without existing gap.toml) uses NullEnricher.
    let (st_code, st_out, st_err) = run_cmd(&[
        "--json",
        "ingest",
        "once",
        "--spec",
        spec_dst.to_str().unwrap(),
    ])
    .await;
    assert_eq!(st_code, EXIT_OK, "out={st_out}\nerr={st_err}");
    let st_val: Value = serde_json::from_str(&st_out).unwrap();
    assert_eq!(st_val["extracted"][0]["enrichment_provider"], "null");
    assert_eq!(
        st_val["extracted"][0]["enrichment_status"],
        "null_passthrough"
    );
    assert_eq!(st_val["extracted"][0]["enrichment_label"], "null");

    // 4. Static cloud endpoint with `allow_cloud_enrichment = false` returns EXIT_CONFIG_ERROR.
    const TEST_DUMMY_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBbDCCARKgAwIBAgIUfO4MmJSZdGGYRN3a41JHAAPEQAEwCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRZ2FwLXRlc3QtZHVtbXktY2EwHhcNMjYxMjA2MDYyNjU5WhcN\n\
MzYxMjAzMDYyNjU5WjAcMRowGAYDVQQDDBFnYXAtdGVzdC1kdW1teS1jYTBZMBMG\n\
ByqGSM49AgEGCCqGSM49AwEHA0IABH8/Uf0AnWemgQNbbl6kn1uV2rME63o6pclG\n\
YhJMq3Z5M/lQyHvuDFzmnozVUwQwNT6HO4hABWGy9klsHnqL7Q6jMjAwMB0GA1Ud\n\
DgQWBBQA8ifzbFot/Jx0CNnJqDWrgegogjAPBgNVHRMBAf8EBTADAQH/MAoGCCqG\n\
SM49BAMCA0gAMEUCIErCmyyh3OSJMyoPNkhTSD3mUQjqC1WUXZpn4Sm6z6g4AiEA\n\
+gMpDDfDrjWUTfC0iyN8ILv8pFe2VWUR74jX1NM0RZw=\n\
-----END CERTIFICATE-----\n";
    let ca_path = tmp.path().join("cloud_ca.pem");
    fs::write(&ca_path, TEST_DUMMY_CA_PEM).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let blocked_cloud_toml = tmp.path().join("blocked_cloud.toml");
    fs::write(
        &blocked_cloud_toml,
        format!(
            r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "gpt-4o-mini"
allow_cloud_enrichment = false
tls_ca_secret = "file://{}"
use_system_ca_bundle = false

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
"#,
            ca_path.display()
        ),
    )
    .unwrap();
    let (bc_code, _, bc_err) = run_cmd(&[
        "--json",
        "ingest",
        "once",
        "--config",
        blocked_cloud_toml.to_str().unwrap(),
    ])
    .await;
    assert_eq!(bc_code, EXIT_CONFIG_ERROR, "stderr={bc_err}");
}

// spec: SEC-062, FED-020, FED-021
#[tokio::test]
async fn doctor_validates_stdio_peer_sha256_allowlist_and_unix_peer_sockets() {
    let tmp = TempDir::new().unwrap();
    let bin = tmp.path().join("peer-stdio-bin");
    let bin_bytes = b"#!/bin/sh\necho ok\n";
    fs::write(&bin, bin_bytes).unwrap();
    let valid_sha = sha256_hex(bin_bytes);
    let wrong_sha = "0".repeat(64);

    // 1. stdio peer branch and federation peer pass with matching sha256 and fail when tampered.
    let stdio_ok = tmp.path().join("stdio-ok.toml");
    fs::write(
        &stdio_ok,
        format!(
            r#"
profile = "dev"

[[branches]]
id = "peer_stdio"
protocol = "peer"
[branches.peer]
transport = "stdio"
endpoint = "stdio://{}"
sha256 = "{valid_sha}"

[[federation.peers]]
id = "fed_stdio"
transport = "stdio"
endpoint = "exec://{}"
sha256 = "{valid_sha}"
"#,
            bin.display(),
            bin.display()
        ),
    )
    .unwrap();
    let (ok_code, ok_out, ok_err) =
        run_cmd(&["--json", "doctor", "--config", stdio_ok.to_str().unwrap()]).await;
    assert_eq!(ok_code, EXIT_OK, "out={ok_out}\nerr={ok_err}");
    let ok_val: Value = serde_json::from_str(&ok_out).unwrap();
    assert_eq!(ok_val["fail_count"], 0);
    let ok_checks = ok_val["checks"].as_array().unwrap();
    assert!(
        ok_checks
            .iter()
            .any(|c| c["id"] == "branches.peer_stdio.exec_allowlist" && c["status"] == "ok"),
        "checks={ok_checks:?}"
    );
    assert!(
        ok_checks
            .iter()
            .any(|c| c["id"] == "federation.peers.fed_stdio.exec_allowlist" && c["status"] == "ok"),
        "checks={ok_checks:?}"
    );

    let stdio_bad = tmp.path().join("stdio-bad.toml");
    fs::write(
        &stdio_bad,
        format!(
            r#"
profile = "dev"

[[branches]]
id = "peer_stdio"
protocol = "peer"
[branches.peer]
transport = "stdio"
endpoint = "stdio://{}"
sha256 = "{wrong_sha}"

[[federation.peers]]
id = "fed_stdio"
transport = "stdio"
endpoint = "exec://{}"
sha256 = "{wrong_sha}"
"#,
            bin.display(),
            bin.display()
        ),
    )
    .unwrap();
    let (bad_code, bad_out, _) =
        run_cmd(&["--json", "doctor", "--config", stdio_bad.to_str().unwrap()]).await;
    assert_eq!(bad_code, EXIT_CONFIG_ERROR, "out={bad_out}");
    let bad_val: Value = serde_json::from_str(&bad_out).unwrap();
    let bad_checks = bad_val["checks"].as_array().unwrap();
    assert!(
        bad_checks
            .iter()
            .any(|c| c["id"] == "branches.peer_stdio.exec_allowlist" && c["status"] == "fail"),
        "checks={bad_checks:?}"
    );
    assert!(
        bad_checks.iter().any(
            |c| c["id"] == "federation.peers.fed_stdio.exec_allowlist" && c["status"] == "fail"
        ),
        "checks={bad_checks:?}"
    );

    // Also verify baseline `crate::doctor::run_doctor` catches tampered stdio peer sha256.
    let mut leg_out = Vec::new();
    let mut leg_err = Vec::new();
    let leg_bad = crate::doctor::run_doctor(&stdio_bad, &mut leg_out, &mut leg_err);
    assert_ne!(leg_bad, 0);
    let leg_bad_text = String::from_utf8(leg_out).unwrap();
    assert!(
        leg_bad_text.contains("[fail]")
            && leg_bad_text.contains("branches.mcp_stdio")
            && leg_bad_text.contains("peer_stdio")
            && leg_bad_text.contains("fed_stdio"),
        "leg_bad_text={leg_bad_text}"
    );

    // 2. unix peer branch warns cleanly when socket does not exist yet.
    let missing_sock = tmp.path().join("not-listening.sock");
    let unix_missing = tmp.path().join("unix-missing.toml");
    fs::write(
        &unix_missing,
        format!(
            r#"
profile = "dev"

[[branches]]
id = "peer_unix"
protocol = "peer"
[branches.peer]
transport = "unix"
endpoint = "unix://{}"
"#,
            missing_sock.display()
        ),
    )
    .unwrap();
    let (miss_code, miss_out, miss_err) = run_cmd(&[
        "--json",
        "doctor",
        "--config",
        unix_missing.to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_code, EXIT_OK, "out={miss_out}\nerr={miss_err}");
    let miss_val: Value = serde_json::from_str(&miss_out).unwrap();
    assert_eq!(miss_val["fail_count"], 0);
    assert!(
        miss_val["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "branches.peer_unix.unix_socket" && c["status"] == "warn"),
        "out={miss_out}"
    );

    // 3. On Unix, unix peer refuses symlinked socket paths and non-socket files, and accepts real sockets.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let short_dir = tempfile::Builder::new()
            .prefix("gap-u")
            .tempdir_in("/tmp")
            .unwrap();
        let real_sock = short_dir.path().join("p.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();

        let sym_sock = short_dir.path().join("s.sock");
        symlink(&real_sock, &sym_sock).unwrap();

        let regular_file = short_dir.path().join("reg.sock");
        fs::write(&regular_file, b"not a socket").unwrap();

        let unix_real = tmp.path().join("unix-real.toml");
        fs::write(
            &unix_real,
            format!(
                r#"
profile = "dev"

[[branches]]
id = "peer_unix"
protocol = "peer"
[branches.peer]
transport = "unix"
endpoint = "unix://{}"
"#,
                real_sock.display()
            ),
        )
        .unwrap();
        let (real_code, real_out, real_err) =
            run_cmd(&["--json", "doctor", "--config", unix_real.to_str().unwrap()]).await;
        assert_eq!(real_code, EXIT_OK, "out={real_out}\nerr={real_err}");
        let real_val: Value = serde_json::from_str(&real_out).unwrap();
        assert!(
            real_val["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == "branches.peer_unix.unix_socket" && c["status"] == "ok"),
            "out={real_out}"
        );

        let unix_sym = tmp.path().join("unix-sym.toml");
        fs::write(
            &unix_sym,
            format!(
                r#"
profile = "dev"

[[branches]]
id = "peer_unix"
protocol = "peer"
[branches.peer]
transport = "unix"
endpoint = "unix://{}"

[[federation.peers]]
id = "fed_unix"
transport = "unix"
endpoint = "unix://{}"
"#,
                sym_sock.display(),
                regular_file.display()
            ),
        )
        .unwrap();
        let (sym_code, sym_out, _) =
            run_cmd(&["--json", "doctor", "--config", unix_sym.to_str().unwrap()]).await;
        assert_eq!(sym_code, EXIT_CONFIG_ERROR, "out={sym_out}");
        let sym_val: Value = serde_json::from_str(&sym_out).unwrap();
        let sym_checks = sym_val["checks"].as_array().unwrap();
        assert!(
            sym_checks.iter().any(|c| {
                c["id"] == "branches.peer_unix.unix_socket"
                    && c["status"] == "fail"
                    && c["message"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("FED-020")
            }),
            "checks={sym_checks:?}"
        );
        assert!(
            sym_checks.iter().any(|c| {
                c["id"] == "federation.peers.fed_unix.unix_socket"
                    && c["status"] == "fail"
                    && c["message"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("FED-020")
            }),
            "checks={sym_checks:?}"
        );
    }
}
