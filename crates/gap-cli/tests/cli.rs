//! In-process integration tests for `gap-cli` (`OPS-044`, `OPS-001`, `SEC-062`, `INV-15`,
//! `Brief §4`, zero sockets, zero child processes).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

async fn run_gap(args: &[&str]) -> (i32, String, String) {
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("gap");
    full_args.extend_from_slice(args);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = gap_cli::cli::run_with_io(full_args, &mut stdout, &mut stderr).await;
    (
        code,
        String::from_utf8(stdout).expect("stdout UTF-8"),
        String::from_utf8(stderr).expect("stderr UTF-8"),
    )
}

// spec: OPS-044
#[tokio::test]
async fn help_lists_every_ops_044_command_and_subcommand() {
    let (code, stdout, stderr) = run_gap(&["--help"]).await;
    assert_eq!(code, 0, "stderr={stderr}");
    for top in [
        "serve",
        "init",
        "doctor",
        "config",
        "models",
        "proposals",
        "snapshot",
        "policy",
        "audit",
        "calibrate",
        "bench",
        "ingest",
        "tasks",
        "purge",
    ] {
        assert!(
            stdout.contains(top),
            "`gap --help` must list `{top}`, got:\n{stdout}"
        );
    }

    let subcommand_groups: &[(&str, &[&str])] = &[
        ("config", &["schema", "check"]),
        ("models", &["pull", "verify"]),
        ("proposals", &["list", "show", "approve", "deny"]),
        ("snapshot", &["show", "diff", "rollback"]),
        ("policy", &["check", "reload"]),
        ("audit", &["verify", "export"]),
        ("ingest", &["run", "once"]),
        ("tasks", &["list", "show", "cancel"]),
    ];
    for (group, subs) in subcommand_groups {
        let (sub_code, sub_out, sub_err) = run_gap(&[group, "--help"]).await;
        assert_eq!(sub_code, 0, "group={group}, stderr={sub_err}");
        for sub in *subs {
            assert!(
                sub_out.contains(sub),
                "`gap {group} --help` must list `{sub}`, got:\n{sub_out}"
            );
        }
    }
}

// spec: OPS-001, OPS-044
#[tokio::test]
async fn config_schema_matches_docs_config_schema_json_and_contains_branches_and_api_keys() {
    let (code, stdout, stderr) = run_gap(&["config", "schema"]).await;
    assert_eq!(code, 0, "stderr={stderr}");

    let parsed: Value = serde_json::from_str(&stdout).expect("schema must be valid JSON");
    assert!(parsed["properties"].get("branches").is_some());
    assert!(parsed["properties"].get("api_keys").is_some());

    let canonical =
        fs::read_to_string(repo_root().join("docs/config.schema.json")).expect("read canonical");
    assert_eq!(
        stdout, canonical,
        "`gap config schema` must match `docs/config.schema.json` byte-for-byte"
    );
}

// spec: OPS-001, OPS-044, INV-15
#[tokio::test]
async fn config_check_accepts_walking_skeleton_and_exits_2_on_broken_or_missing_files() {
    let skeleton = repo_root().join("examples/walking-skeleton/gap.toml");
    let (code, stdout, stderr) = run_gap(&["config", "check", skeleton.to_str().unwrap()]).await;
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.contains("ok:"));

    // Nonexistent config -> exit 2
    let (missing_code, _, _) = run_gap(&["config", "check", "/nonexistent/gap.toml"]).await;
    assert_eq!(missing_code, 2);

    // serve with nonexistent config -> exit 2 (before any socket bind)
    let (serve_bad_code, _, _) = run_gap(&["serve", "--config", "/nonexistent/gap.toml"]).await;
    assert_eq!(serve_bad_code, 2);

    // Missing OpenAPI document -> exit 2 naming branches[0].openapi.spec
    let tmp = TempDir::new().unwrap();
    let broken = tmp.path().join("gap.toml");
    fs::write(
        &broken,
        r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "missing.openapi.json"
base_url = "http://127.0.0.1:9101"
"#,
    )
    .unwrap();
    let (b_code, _, b_err) = run_gap(&["config", "check", broken.to_str().unwrap()]).await;
    assert_eq!(b_code, 2);
    assert!(
        b_err.contains("branches[0].openapi.spec"),
        "expected branches[0].openapi.spec in stderr, got: {b_err}"
    );

    // Inline secret canary -> exit 2 and canary never echoed
    let canary = "sk-cli-canary-secret-11223344";
    let secret_toml = tmp.path().join("secret.toml");
    fs::write(
        &secret_toml,
        format!(
            r#"
profile = "dev"
[auth]
introspection_client_secret = "{canary}"
"#
        ),
    )
    .unwrap();
    let (s_code, s_out, s_err) = run_gap(&["config", "check", secret_toml.to_str().unwrap()]).await;
    assert_eq!(s_code, 2);
    assert!(!s_out.contains(canary));
    assert!(!s_err.contains(canary));
}

// spec: OPS-044, OPS-001
#[tokio::test]
async fn init_writes_walking_skeleton_template_passes_config_check_and_respects_force() {
    let tmp = TempDir::new().unwrap();
    let project_dir = tmp.path().join("my-gap-project");

    let (code, _out, err) = run_gap(&["init", project_dir.to_str().unwrap()]).await;
    assert_eq!(code, 0, "init failed: {err}");

    for rel in [
        "gap.toml",
        "shop.openapi.json",
        "README.md",
        "fixtures/rest_fixture.py",
        "fixtures/mcp_fixture.py",
    ] {
        assert!(
            project_dir.join(rel).is_file(),
            "`gap init` must create `{rel}`"
        );
    }

    // Generated gap.toml must pass `gap config check`.
    let generated_toml = project_dir.join("gap.toml");
    let (chk_code, _, chk_err) =
        run_gap(&["config", "check", generated_toml.to_str().unwrap()]).await;
    assert_eq!(chk_code, 0, "generated gap.toml failed check: {chk_err}");

    // Modify gap.toml and verify `gap init` without `--force` refuses to overwrite it.
    let custom_marker = "# user-custom-sentinel\n";
    fs::write(&generated_toml, custom_marker).unwrap();
    let (no_force_code, _, no_force_err) = run_gap(&["init", project_dir.to_str().unwrap()]).await;
    assert_eq!(
        no_force_code, 2,
        "init without --force must fail when files exist: {no_force_err}"
    );
    assert_eq!(
        fs::read_to_string(&generated_toml).unwrap(),
        custom_marker,
        "init without --force must not overwrite existing file"
    );

    // With `--force`, overwrites cleanly and passes `config check` again.
    let (force_code, _, force_err) =
        run_gap(&["init", project_dir.to_str().unwrap(), "--force"]).await;
    assert_eq!(force_code, 0, "init --force failed: {force_err}");
    assert_ne!(fs::read_to_string(&generated_toml).unwrap(), custom_marker);
    let (rechk_code, _, _) = run_gap(&["config", "check", generated_toml.to_str().unwrap()]).await;
    assert_eq!(rechk_code, 0);
}

// spec: OPS-044, SEC-070
#[cfg(unix)]
#[tokio::test]
async fn init_refuses_symlinks_escaping_target_dir_even_with_force() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "DO_NOT_OVERWRITE").unwrap();

    // Case 1: target DIR itself is a symlink pointing outside.
    let ws1 = TempDir::new().unwrap();
    let sym_dir = ws1.path().join("sym-target");
    symlink(outside.path(), &sym_dir).unwrap();
    let (c1, _, e1) = run_gap(&["init", sym_dir.to_str().unwrap(), "--force"]).await;
    assert_ne!(c1, 0, "init must refuse symlinked target DIR");
    assert!(e1.contains("symlink"), "stderr={e1}");
    assert!(
        !outside.path().join("gap.toml").exists(),
        "init must never write into symlinked outside dir"
    );

    // Case 2: gap.toml inside target DIR is a symlink to outside victim.txt.
    let ws2 = TempDir::new().unwrap();
    symlink(&victim, ws2.path().join("gap.toml")).unwrap();
    let (c2, _, e2) = run_gap(&["init", ws2.path().to_str().unwrap(), "--force"]).await;
    assert_ne!(
        c2, 0,
        "init --force must refuse symlinked file escaping target DIR"
    );
    assert!(e2.contains("symlink"), "stderr={e2}");
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "DO_NOT_OVERWRITE",
        "victim outside DIR must remain untouched"
    );

    // Case 3: `fixtures` subdirectory inside target DIR is a symlink to outside.
    let ws3 = TempDir::new().unwrap();
    symlink(outside.path(), ws3.path().join("fixtures")).unwrap();
    let (c3, _, e3) = run_gap(&["init", ws3.path().to_str().unwrap(), "--force"]).await;
    assert_ne!(
        c3, 0,
        "init --force must refuse symlinked subdirectory escaping target DIR"
    );
    assert!(e3.contains("symlink"), "stderr={e3}");
    assert!(
        !outside.path().join("rest_fixture.py").exists(),
        "init must never write into symlinked fixtures dir"
    );
}

// spec: OPS-044, OPS-001, SEC-072
#[tokio::test]
async fn doctor_passes_walking_skeleton_warns_on_t2_and_marks_m1_unavailable_checks_skipped() {
    let skeleton = repo_root().join("examples/walking-skeleton/gap.toml");
    let (code, stdout, stderr) = run_gap(&["doctor", "--config", skeleton.to_str().unwrap()]).await;
    assert_eq!(
        code, 0,
        "doctor failed on walking-skeleton: stdout={stdout}\nstderr={stderr}"
    );
    assert!(stdout.contains("[ok]"));
    assert!(!stdout.contains("[fail]"));
    assert!(stdout.contains("skipped (not available in M1)"));

    // T2 branch produces `[warn]` with fix hint and still exits 0.
    let tmp = TempDir::new().unwrap();
    let t2_toml = tmp.path().join("gap.toml");
    fs::write(
        &t2_toml,
        r#"
profile = "dev"

[[branches]]
id = "quarantined_mcp"
protocol = "mcp"
trust = "T2"
[branches.mcp]
transport = "http"
url = "http://127.0.0.1:9102/mcp"
"#,
    )
    .unwrap();
    let (w_code, w_out, w_err) = run_gap(&["doctor", "--config", t2_toml.to_str().unwrap()]).await;
    assert_eq!(w_code, 0, "warn-only doctor run must exit 0: {w_err}");
    assert!(
        w_out.contains("[warn]") && w_out.contains("quarantined_mcp") && w_out.contains("fix:"),
        "expected T2 warning naming branch + fix hint, got:\n{w_out}"
    );
}

// spec: OPS-044, OPS-001
#[tokio::test]
async fn doctor_fails_when_config_cannot_parse() {
    let tmp = TempDir::new().unwrap();
    let bad_toml = tmp.path().join("gap.toml");
    fs::write(&bad_toml, "profile = [not_a_string]\n").unwrap();

    let (code, stdout, stderr) = run_gap(&["doctor", "--config", bad_toml.to_str().unwrap()]).await;
    assert_ne!(code, 0);
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("[fail]") && combined.contains("fix:"));
}

// spec: OPS-044, OPS-001
#[tokio::test]
async fn doctor_fails_when_referenced_openapi_file_missing() {
    let tmp = TempDir::new().unwrap();
    let gap_toml = tmp.path().join("gap.toml");
    fs::write(
        &gap_toml,
        r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "does_not_exist.openapi.json"
base_url = "http://127.0.0.1:9101"
"#,
    )
    .unwrap();

    let (code, stdout, _stderr) =
        run_gap(&["doctor", "--config", gap_toml.to_str().unwrap()]).await;
    assert_ne!(code, 0);
    assert!(
        stdout.contains("[fail]")
            && stdout.contains("does_not_exist.openapi.json")
            && stdout.contains("fix:"),
        "expected [fail] naming missing spec + fix, got:\n{stdout}"
    );
}

// spec: OPS-044, OPS-002
#[tokio::test]
async fn doctor_fails_when_server_listen_invalid_socket_addr() {
    let tmp = TempDir::new().unwrap();
    let gap_toml = tmp.path().join("gap.toml");
    fs::write(
        &gap_toml,
        r#"
profile = "dev"
[server]
listen = "not-a-socket-addr"
"#,
    )
    .unwrap();

    let (code, stdout, _stderr) =
        run_gap(&["doctor", "--config", gap_toml.to_str().unwrap()]).await;
    assert_ne!(code, 0);
    assert!(
        stdout.contains("[fail]") && stdout.contains("server.listen") && stdout.contains("fix:"),
        "expected [fail] on server.listen, got:\n{stdout}"
    );
}

// spec: OPS-044, OPS-001, OPS-002
#[tokio::test]
async fn doctor_fails_when_server_listen_is_wildcard_in_prod() {
    let tmp = TempDir::new().unwrap();
    let key_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    for wildcard in ["0.0.0.0:8080", "[::]:8080"] {
        let gap_toml = tmp.path().join("gap.toml");
        fs::write(
            &gap_toml,
            format!(
                r#"
profile = "prod"

[server]
listen = "{wildcard}"

[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]
"#
            ),
        )
        .unwrap();

        let (code, stdout, _stderr) =
            run_gap(&["doctor", "--config", gap_toml.to_str().unwrap()]).await;
        assert_ne!(code, 0, "wildcard {wildcard} in prod must fail doctor");
        assert!(
            stdout.contains("[fail]")
                && stdout.contains("server.listen")
                && stdout.contains("fix:"),
            "expected [fail] on wildcard {wildcard}, got:\n{stdout}"
        );
    }
}

// spec: OPS-044, OPS-001, SEC-002
#[tokio::test]
async fn doctor_fails_when_prod_has_no_api_keys() {
    let tmp = TempDir::new().unwrap();
    let gap_toml = tmp.path().join("gap.toml");
    fs::write(
        &gap_toml,
        r#"
profile = "prod"

[server]
listen = "127.0.0.1:8080"
"#,
    )
    .unwrap();

    let (code, stdout, _stderr) =
        run_gap(&["doctor", "--config", gap_toml.to_str().unwrap()]).await;
    assert_ne!(code, 0, "prod config without api_keys must fail doctor");
    assert!(
        stdout.contains("[fail]") && stdout.contains("auth.api_keys") && stdout.contains("fix:"),
        "expected [fail] on auth.api_keys, got:\n{stdout}"
    );
}

// spec: OPS-044, SEC-062
#[tokio::test]
async fn doctor_fails_when_stdio_mcp_binary_missing_or_sha256_mismatches() {
    let tmp = TempDir::new().unwrap();
    let fake_bin = tmp.path().join("mcp-tool-bin");
    fs::write(&fake_bin, b"#!/bin/sh\necho ok\n").unwrap();

    // Wrong sha256 -> doctor must fail
    let wrong_sha = "0000000000000000000000000000000000000000000000000000000000000000";
    let bad_hash_toml = tmp.path().join("bad_hash.toml");
    fs::write(
        &bad_hash_toml,
        format!(
            r#"
profile = "dev"

[[branches]]
id = "local_stdio"
protocol = "mcp"
[branches.mcp]
transport = "stdio"
command = "{}"
sha256 = "{wrong_sha}"
"#,
            fake_bin.display()
        ),
    )
    .unwrap();

    let (code_mismatch, out_mismatch, _) =
        run_gap(&["doctor", "--config", bad_hash_toml.to_str().unwrap()]).await;
    assert_ne!(code_mismatch, 0);
    assert!(
        out_mismatch.contains("[fail]")
            && out_mismatch.contains("branches.mcp_stdio")
            && out_mismatch.contains("fix:"),
        "expected [fail] on sha256 mismatch, got:\n{out_mismatch}"
    );

    // Missing executable -> doctor must fail
    let missing_bin = tmp.path().join("does-not-exist-bin");
    let missing_toml = tmp.path().join("missing_bin.toml");
    fs::write(
        &missing_toml,
        format!(
            r#"
profile = "dev"

[[branches]]
id = "local_stdio"
protocol = "mcp"
[branches.mcp]
transport = "stdio"
command = "{}"
sha256 = "{wrong_sha}"
"#,
            missing_bin.display()
        ),
    )
    .unwrap();
    let (code_missing, out_missing, _) =
        run_gap(&["doctor", "--config", missing_toml.to_str().unwrap()]).await;
    assert_ne!(code_missing, 0);
    assert!(
        out_missing.contains("[fail]") && out_missing.contains("branches.mcp_stdio"),
        "expected [fail] on missing stdio binary, got:\n{out_missing}"
    );
}

// spec: OPS-044
#[tokio::test]
async fn later_wp_commands_print_single_line_with_wp_id_and_exit_2() {
    let cases: &[(&[&str], &str)] = &[
        (&["models", "pull"], "WP-M2-04"),
        (&["models", "verify"], "WP-M2-04"),
        (&["ingest", "run"], "WP-M4-01"),
        (&["ingest", "once"], "WP-M4-01"),
        (&["proposals", "list"], "WP-M4-07"),
        (&["proposals", "show", "prop-1"], "WP-M4-07"),
        (&["proposals", "approve", "prop-1"], "WP-M4-07"),
        (&["proposals", "deny", "prop-1"], "WP-M4-07"),
        (&["snapshot", "show"], "WP-M4-09"),
        (&["snapshot", "diff"], "WP-M4-09"),
        (&["snapshot", "rollback"], "WP-M4-09"),
        (&["calibrate"], "WP-M5-04"),
        (&["tasks", "list"], "WP-M6-02"),
        (&["tasks", "show", "task-1"], "WP-M6-02"),
        (&["tasks", "cancel", "task-1"], "WP-M6-02"),
        (&["policy", "check"], "WP-M6-05"),
        (&["policy", "reload"], "WP-M6-05"),
        (&["audit", "verify"], "WP-M6-11"),
        (&["audit", "export"], "WP-M6-11"),
        (&["purge"], "WP-M7-01"),
        (&["bench"], "WP-M7-05"),
    ];

    for (argv, expected_wp) in cases {
        let (code, stdout, stderr) = run_gap(argv).await;
        assert_eq!(code, 2, "argv={argv:?} must exit 2");
        let combined = format!("{stdout}{stderr}");
        let lines: Vec<&str> = combined.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "argv={argv:?} must emit exactly one line, got: {combined:?}"
        );
        assert_eq!(
            lines[0],
            format!("not available in this build ({expected_wp})"),
            "argv={argv:?}"
        );
    }
}

// spec: GQLX-008
// spec: ING-012
#[tokio::test]
async fn cli_ingest_prisma_supports_json_human_and_error_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let schema_path = tmp.path().join("app.prisma");
    fs::write(
        &schema_path,
        r#"
datasource db {
  provider = "sqlite"
  url      = "file:./dev.db"
}

model Org {
  id   Int    @id
  name String
}

model Member {
  id       Int    @id
  tenantId String @map("tenant_id")
  orgId    Int    @map("org_id")
  org      Org    @relation(fields: [orgId], references: [id])
}
"#,
    )
    .unwrap();

    let (code, stdout, stderr) = run_gap(&[
        "--json",
        "ingest",
        "prisma",
        "--schema",
        schema_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code, 0, "stderr={stderr}");
    let payload: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["sql_config"]["dialect"], "sqlite");
    assert!(
        payload["candidate_joins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| {
                j["from_type"] == "Member"
                    && j["from_field"] == "org_id"
                    && j["to_type"] == "Org"
                    && j["to_field"] == "id"
            })
    );

    let missing = tmp.path().join("missing.prisma");
    let (m_code, _, _) =
        run_gap(&["ingest", "prisma", "--schema", missing.to_str().unwrap()]).await;
    assert_eq!(m_code, 4);

    let malformed = tmp.path().join("bad.prisma");
    fs::write(&malformed, "model Bad { id UnknownType }").unwrap();
    let (b_code, _, _) =
        run_gap(&["ingest", "prisma", "--schema", malformed.to_str().unwrap()]).await;
    assert_eq!(b_code, 2);
}

// spec: GQL-063, GQL-064
#[tokio::test]
async fn doctor_warns_when_prod_enables_graphql_field_suggestions() {
    let tmp = TempDir::new().unwrap();
    let key_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Prod with explicit graphql_field_suggestions = true emits [warn] gateway.anti_recon.
    let unsafe_prod = tmp.path().join("prod-unsafe.toml");
    fs::write(
        &unsafe_prod,
        format!(
            r#"
profile = "prod"

[server]
listen = "127.0.0.1:8080"

[gateway]
graphql_field_suggestions = true

[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]
"#
        ),
    )
    .unwrap();
    let (code, stdout, stderr) =
        run_gap(&["doctor", "--config", unsafe_prod.to_str().unwrap()]).await;
    assert_eq!(
        code, 0,
        "warn-only doctor run must exit 0: {stderr}\nstdout:\n{stdout}"
    );
    assert!(
        stdout.contains("[warn]")
            && stdout.contains("gateway.anti_recon")
            && stdout.contains("GQL-063"),
        "expected [warn] gateway.anti_recon warning, got:\n{stdout}"
    );

    // Prod with default anti-recon posture emits [ok] gateway.anti_recon.
    let safe_prod = tmp.path().join("prod-safe.toml");
    fs::write(
        &safe_prod,
        format!(
            r#"
profile = "prod"

[server]
listen = "127.0.0.1:8080"

[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]
"#
        ),
    )
    .unwrap();
    let (ok_code, ok_out, ok_err) =
        run_gap(&["doctor", "--config", safe_prod.to_str().unwrap()]).await;
    assert_eq!(ok_code, 0, "stderr={ok_err}\nstdout:\n{ok_out}");
    assert!(
        ok_out.contains("[ok]") && ok_out.contains("gateway.anti_recon"),
        "expected [ok] gateway.anti_recon line, got:\n{ok_out}"
    );
}

async fn run_gap_full(args: &[&str]) -> (i32, String, String) {
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("gap");
    full_args.extend_from_slice(args);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = gap_cli::commands::run_with_io(full_args, &mut stdout, &mut stderr).await;
    (
        code,
        String::from_utf8(stdout).expect("stdout UTF-8"),
        String::from_utf8(stderr).expect("stderr UTF-8"),
    )
}

// spec: OPS-044, RTE-007, RTE-008, ING-039, INV-15
#[tokio::test]
async fn doctor_validates_embeddings_provider_posture_across_legacy_and_full_cli() {
    let tmp = TempDir::new().unwrap();
    let key_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. Built-in `in_process` `bge-small-en-v1.5` passes both legacy doctor and full JSON doctor.
    let inproc_toml = tmp.path().join("inproc.toml");
    fs::write(
        &inproc_toml,
        r#"
profile = "dev"
[embeddings]
provider = "in_process"
model = "bge-small-en-v1.5"
"#,
    )
    .unwrap();
    let (c_leg, out_leg, err_leg) =
        run_gap(&["doctor", "--config", inproc_toml.to_str().unwrap()]).await;
    assert_eq!(c_leg, 0, "stderr={err_leg}\nstdout={out_leg}");
    assert!(
        out_leg.contains("[ok]") && out_leg.contains("embeddings.provider"),
        "expected [ok] embeddings.provider in legacy doctor, got:\n{out_leg}"
    );

    let (c_full, out_full, err_full) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        inproc_toml.to_str().unwrap(),
    ])
    .await;
    assert_eq!(c_full, 0, "stderr={err_full}\nstdout={out_full}");
    let full_json: Value = serde_json::from_str(&out_full).unwrap();
    let emb_check = full_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "embeddings.provider")
        .expect("doctor --json must include embeddings.provider");
    assert_eq!(emb_check["status"], "ok");

    // 2. Local loopback Ollama passes doctor.
    let ollama_toml = tmp.path().join("ollama.toml");
    fs::write(
        &ollama_toml,
        r#"
profile = "dev"
[embeddings]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/api/embed"
model = "nomic-embed-text"
"#,
    )
    .unwrap();
    let (c_ol, out_ol, _) = run_gap(&["doctor", "--config", ollama_toml.to_str().unwrap()]).await;
    assert_eq!(c_ol, 0, "stdout={out_ol}");
    assert!(out_ol.contains("[ok]") && out_ol.contains("embeddings.provider"));

    // 3. `in_process` custom model missing `weights_path`/`tokenizer_path` fails doctor.
    let bad_inproc = tmp.path().join("bad-inproc.toml");
    fs::write(
        &bad_inproc,
        r#"
profile = "dev"
[embeddings]
provider = "in_process"
model = "custom-missing-weights"
dimension = 128
"#,
    )
    .unwrap();
    let (c_bi, out_bi, _) = run_gap(&["doctor", "--config", bad_inproc.to_str().unwrap()]).await;
    assert_ne!(c_bi, 0);
    assert!(out_bi.contains("[fail]") && out_bi.contains("embeddings.provider"));

    // 4. Cloud endpoint with `allow_cloud_embeddings = false` fails closed.
    let blocked_cloud = tmp.path().join("blocked-cloud.toml");
    fs::write(
        &blocked_cloud,
        r#"
profile = "dev"
[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "text-embedding-3-small"
allow_cloud_embeddings = false
"#,
    )
    .unwrap();
    let (c_bc, out_bc, _) = run_gap(&["doctor", "--config", blocked_cloud.to_str().unwrap()]).await;
    assert_ne!(c_bc, 0);
    assert!(
        out_bc.contains("[fail]")
            && out_bc.contains("embeddings.provider")
            && out_bc.contains("allow_cloud_embeddings"),
        "stdout={out_bc}"
    );

    // 5. Cloud cleartext `http://` fails closed even when `allow_cloud_embeddings = true`.
    let cloud_http = tmp.path().join("cloud-http.toml");
    fs::write(
        &cloud_http,
        r#"
profile = "dev"
[embeddings]
provider = "openai_compatible"
endpoint = "http://api.openai.com/v1"
model = "text-embedding-3-small"
allow_cloud_embeddings = true
allow_insecure_http = true
"#,
    )
    .unwrap();
    let (c_ch, out_ch, _) = run_gap(&["doctor", "--config", cloud_http.to_str().unwrap()]).await;
    assert_ne!(c_ch, 0);
    assert!(
        out_ch.contains("[fail]")
            && out_ch.contains("embeddings.provider")
            && out_ch.contains("https://"),
        "stdout={out_ch}"
    );

    // 6. `prod` cloud endpoint without `api_key_secret` fails closed.
    let prod_no_key = tmp.path().join("prod-no-key.toml");
    fs::write(
        &prod_no_key,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "text-embedding-3-small"
allow_cloud_embeddings = true
"#
        ),
    )
    .unwrap();
    let (c_pnk, out_pnk, _) = run_gap(&["doctor", "--config", prod_no_key.to_str().unwrap()]).await;
    assert_ne!(c_pnk, 0);
    assert!(
        out_pnk.contains("[fail]")
            && out_pnk.contains("embeddings.provider")
            && out_pnk.contains("api_key_secret"),
        "stdout={out_pnk}"
    );

    // 7. On Unix, world-readable `file://` `embeddings.api_key_secret` triggers vault posture fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let secret_file = tmp.path().join("embed-api-key.txt");
        fs::write(&secret_file, "opaque-file-secret-value\n").unwrap();
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o644)).unwrap();
        let vault_toml = tmp.path().join("vault-embed.toml");
        fs::write(
            &vault_toml,
            format!(
                r#"
profile = "dev"
[embeddings]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/api/embed"
model = "nomic-embed-text"
api_key_secret = "file://{}"
"#,
                secret_file.display()
            ),
        )
        .unwrap();
        let (c_v, out_v, _) =
            run_gap_full(&["--json", "doctor", "--config", vault_toml.to_str().unwrap()]).await;
        assert_ne!(c_v, 0);
        let vj: Value = serde_json::from_str(&out_v).unwrap();
        let vault_check = vj["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "security.vault.embeddings.api_key_secret")
            .expect("full doctor must inspect embeddings.api_key_secret file mode");
        assert_eq!(vault_check["status"], "fail");
    }
}

// spec: RTE-049, RTE-051, INV-15
#[tokio::test]
async fn doctor_validates_s1_router_diagnostics_tls_and_prod_warnings() {
    const TEST_CA_PEM: &str = "\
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

    let tmp = TempDir::new().unwrap();
    let key_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let api_canary = "canary-router-secret-998877";
    let key_file = tmp.path().join("router-api.key");
    fs::write(&key_file, format!("{api_canary}\n")).unwrap();
    let ca_file = tmp.path().join("router-ca.pem");
    fs::write(&ca_file, TEST_CA_PEM).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&ca_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 1. Prod with `gemini_decisions` (`gemini-decision-2`), custom TLS CA, and 0600 key passes `s1.router` with `ok`.
    let prod_v2_toml = tmp.path().join("prod-gemini-v2.toml");
    fs::write(
        &prod_v2_toml,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "gemini_decisions"
endpoint = "https://generativelanguage.googleapis.com"
api_key_secret = "file://{}"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
pqc_tls_mode = "hybrid_strict"
"#,
            key_file.display(),
            ca_file.display()
        ),
    )
    .unwrap();
    let (c_v2, out_v2, err_v2) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_v2_toml.to_str().unwrap(),
    ])
    .await;
    assert!(
        !out_v2.contains(api_canary) && !err_v2.contains(api_canary),
        "doctor output must never leak router secret canary"
    );
    let j_v2: Value = serde_json::from_str(&out_v2).unwrap();
    let r_v2 = j_v2["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .expect("s1.router check present");
    assert_eq!(r_v2["status"], "ok", "check={r_v2}\ncode={c_v2}");
    let msg_v2 = r_v2["message"].as_str().unwrap();
    assert!(msg_v2.contains("provider=gemini_decisions"));
    assert!(msg_v2.contains("model=gemini-decision-2"));
    assert!(msg_v2.contains("tls=custom(tls_ca_secret)"));
    assert!(msg_v2.contains("pqc_tls_mode=hybrid_strict"));

    // 2. Prod with `jev` + rolling/default `jev-latest` emits `warn` recommending `jev-1.16.0`.
    let prod_jev_latest = tmp.path().join("prod-jev-latest.toml");
    fs::write(
        &prod_jev_latest,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "jev"
endpoint = "https://api.typesafe.ai"
api_key_secret = "file://{}"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            key_file.display(),
            ca_file.display()
        ),
    )
    .unwrap();
    let (_c_jl, out_jl, err_jl) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_jev_latest.to_str().unwrap(),
    ])
    .await;
    assert!(!out_jl.contains(api_canary) && !err_jl.contains(api_canary));
    let j_jl: Value = serde_json::from_str(&out_jl).unwrap();
    let r_jl = j_jl["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_jl["status"], "warn", "check={r_jl}");
    assert!(r_jl["message"].as_str().unwrap().contains("jev-latest"));
    assert!(r_jl["fix"].as_str().unwrap().contains("jev-1.16.0"));

    // 3. Prod with `jev` pinned to `jev-1.16.0` passes cleanly with `ok`.
    let prod_jev_lts = tmp.path().join("prod-jev-lts.toml");
    fs::write(
        &prod_jev_lts,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "jev"
model = "jev-1.16.0"
endpoint = "https://api.typesafe.ai"
api_key_secret = "file://{}"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            key_file.display(),
            ca_file.display()
        ),
    )
    .unwrap();
    let (_c_lts, out_lts, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_jev_lts.to_str().unwrap(),
    ])
    .await;
    let j_lts: Value = serde_json::from_str(&out_lts).unwrap();
    let r_lts = j_lts["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_lts["status"], "ok", "check={r_lts}");
    assert!(
        r_lts["message"]
            .as_str()
            .unwrap()
            .contains("model=jev-1.16.0")
    );

    // 4. Prod with `gemini_decision_1` emits `warn` recommending `gemini_decisions` / `gemini-decision-2`.
    let prod_gem_v1 = tmp.path().join("prod-gemini-v1.toml");
    fs::write(
        &prod_gem_v1,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "gemini_decision_1"
endpoint = "https://generativelanguage.googleapis.com"
api_key_secret = "file://{}"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            key_file.display(),
            ca_file.display()
        ),
    )
    .unwrap();
    let (_c_v1, out_v1, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_gem_v1.to_str().unwrap(),
    ])
    .await;
    let j_v1: Value = serde_json::from_str(&out_v1).unwrap();
    let r_v1 = j_v1["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_v1["status"], "warn", "check={r_v1}");
    assert!(
        r_v1["fix"].as_str().unwrap().contains("gemini_decisions")
            && r_v1["fix"].as_str().unwrap().contains("gemini-decision-2")
    );

    // 5. HTTPS endpoint with `use_system_ca_bundle = false` and no `tls_ca_secret` fails `s1.router`.
    let https_no_ca = tmp.path().join("https-no-ca.toml");
    fs::write(
        &https_no_ca,
        r#"
profile = "dev"
[router]
provider = "gemini_decisions"
endpoint = "https://generativelanguage.googleapis.com"
use_system_ca_bundle = false
"#,
    )
    .unwrap();
    let (c_noca, out_noca, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        https_no_ca.to_str().unwrap(),
    ])
    .await;
    assert_ne!(c_noca, 0);
    let j_noca: Value = serde_json::from_str(&out_noca).unwrap();
    let r_noca = j_noca["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_noca["status"], "fail", "check={r_noca}");
    assert!(
        r_noca["message"]
            .as_str()
            .unwrap()
            .contains("tls_ca_secret")
    );

    // 6. Invalid PEM in `tls_ca_secret` and insecure 0644 `api_key_secret` fail `s1.router` without leaking secrets.
    let bad_ca_file = tmp.path().join("bad-ca.pem");
    fs::write(&bad_ca_file, "not-a-valid-pem").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_ca_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bad_ca_toml = tmp.path().join("bad-ca.toml");
    fs::write(
        &bad_ca_toml,
        format!(
            r#"
profile = "dev"
[router]
provider = "gemini_decisions"
endpoint = "https://generativelanguage.googleapis.com"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            bad_ca_file.display()
        ),
    )
    .unwrap();
    let (c_bca, out_bca, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        bad_ca_toml.to_str().unwrap(),
    ])
    .await;
    assert_ne!(c_bca, 0);
    let j_bca: Value = serde_json::from_str(&out_bca).unwrap();
    let r_bca = j_bca["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_bca["status"], "fail", "check={r_bca}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
        let (c_perm, out_perm, err_perm) = run_gap_full(&[
            "--json",
            "doctor",
            "--config",
            prod_v2_toml.to_str().unwrap(),
        ])
        .await;
        assert_ne!(c_perm, 0);
        assert!(!out_perm.contains(api_canary) && !err_perm.contains(api_canary));
        let j_perm: Value = serde_json::from_str(&out_perm).unwrap();
        let r_perm = j_perm["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "s1.router")
            .unwrap();
        assert_eq!(r_perm["status"], "fail", "check={r_perm}");
    }

    // 7. Invalid `pqc_tls_mode` fails `gap doctor` with non-zero exit code.
    let bad_pqc_toml = tmp.path().join("bad-pqc.toml");
    fs::write(
        &bad_pqc_toml,
        r#"
profile = "dev"
[router]
provider = "gemini_decisions"
endpoint = "https://generativelanguage.googleapis.com"
pqc_tls_mode = "invalid_mode"
"#,
    )
    .unwrap();
    let (c_pqc, out_pqc, err_pqc) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        bad_pqc_toml.to_str().unwrap(),
    ])
    .await;
    assert_ne!(
        c_pqc, 0,
        "invalid pqc_tls_mode must fail doctor: out={out_pqc} err={err_pqc}"
    );

    // 8. Prod with `provider = "jev_lts"` (default `jev-1.16.0`) passes cleanly with `ok`.
    let prod_jev_lts_provider = tmp.path().join("prod-jev-lts-provider.toml");
    fs::write(
        &prod_jev_lts_provider,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "jev_lts"
endpoint = "https://api.typesafe.ai"
api_key_secret = "file://{}"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            key_file.display(),
            ca_file.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (_c_jlts, out_jlts, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_jev_lts_provider.to_str().unwrap(),
    ])
    .await;
    let j_jlts: Value = serde_json::from_str(&out_jlts).unwrap();
    let r_jlts = j_jlts["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_jlts["status"], "ok", "check={r_jlts}");
    assert!(
        r_jlts["message"]
            .as_str()
            .unwrap()
            .contains("provider=jev_lts")
    );
    assert!(
        r_jlts["message"]
            .as_str()
            .unwrap()
            .contains("model=jev-1.16.0")
    );

    // 9. Prod with `provider = "laya_serve"` + `vega` + optional `min_confidence`/`max_len` passes `ok`.
    let prod_laya_serve = tmp.path().join("prod-laya-serve.toml");
    fs::write(
        &prod_laya_serve,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "laya_serve"
model = "vega"
endpoint = "https://laya.example.com"
min_confidence = 0.7
max_len = 73728
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            ca_file.display()
        ),
    )
    .unwrap();
    let (_c_ls, out_ls, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_laya_serve.to_str().unwrap(),
    ])
    .await;
    let j_ls: Value = serde_json::from_str(&out_ls).unwrap();
    let r_ls = j_ls["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_ls["status"], "ok", "check={r_ls}");
    assert!(
        r_ls["message"]
            .as_str()
            .unwrap()
            .contains("provider=laya_serve")
    );
    assert!(r_ls["message"].as_str().unwrap().contains("model=vega"));

    // 10. Prod with legacy `receptron_laya` emits `warn` recommending `laya_serve`.
    let prod_legacy_laya = tmp.path().join("prod-receptron-laya.toml");
    fs::write(
        &prod_legacy_laya,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[router]
provider = "receptron_laya"
endpoint = "https://laya.example.com"
tls_ca_secret = "file://{}"
use_system_ca_bundle = false
"#,
            ca_file.display()
        ),
    )
    .unwrap();
    let (_c_rl, out_rl, _) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        prod_legacy_laya.to_str().unwrap(),
    ])
    .await;
    let j_rl: Value = serde_json::from_str(&out_rl).unwrap();
    let r_rl = j_rl["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "s1.router")
        .unwrap();
    assert_eq!(r_rl["status"], "warn", "check={r_rl}");
    assert!(r_rl["fix"].as_str().unwrap().contains("laya_serve"));
}

// spec: OPS-044, RTE-007, RTE-008, ING-039, INV-17
#[tokio::test]
async fn ingest_once_reports_embedding_status_and_fails_closed_on_blocked_cloud_endpoint() {
    let tmp = TempDir::new().unwrap();
    let skeleton = repo_root().join("examples/walking-skeleton");
    fs::copy(
        skeleton.join("shop.openapi.json"),
        tmp.path().join("shop.openapi.json"),
    )
    .unwrap();

    // 1. Active `in_process` `bge-small-en-v1.5` embeddings reported in both JSON and human output.
    let active_cfg = tmp.path().join("active.toml");
    fs::write(
        &active_cfg,
        r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
allow_insecure_upstream = true

[embeddings]
provider = "in_process"
model = "bge-small-en-v1.5"
"#,
    )
    .unwrap();

    let (c_json, out_json, err_json) = run_gap_full(&[
        "--json",
        "ingest",
        "once",
        "--config",
        active_cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(c_json, 0, "stderr={err_json}\nstdout={out_json}");
    let payload: Value = serde_json::from_str(&out_json).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["embedding_provider"], "in_process");
    assert_eq!(payload["embedding_model"], "bge-small-en-v1.5@384");
    assert_eq!(payload["embedding_dimension"], 384);
    assert_eq!(payload["embedding_status"], "active");
    assert!(
        payload["embedded_vectors"].as_u64().unwrap_or(0) > 0,
        "expected embedded_vectors > 0, got {payload}"
    );

    let (c_hum, out_hum, err_hum) =
        run_gap_full(&["ingest", "once", "--config", active_cfg.to_str().unwrap()]).await;
    assert_eq!(c_hum, 0, "stderr={err_hum}\nstdout={out_hum}");
    assert!(
        out_hum.contains("embedding_provider=in_process")
            && out_hum.contains("embedding_status=active")
            && out_hum.contains("embedded_vectors=4"),
        "human ingest output must report embedding status, got:\n{out_hum}"
    );

    // 2. Blocked cloud endpoint fails closed with `EXIT_CONFIG_ERROR` (2).
    let blocked_cfg = tmp.path().join("blocked.toml");
    fs::write(
        &blocked_cfg,
        r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
allow_insecure_upstream = true

[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "text-embedding-3-small"
allow_cloud_embeddings = false
"#,
    )
    .unwrap();
    let (c_blk, _, err_blk) = run_gap_full(&[
        "--json",
        "ingest",
        "once",
        "--config",
        blocked_cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(
        c_blk, 2,
        "blocked cloud endpoint in ingest must exit 2, stderr={err_blk}"
    );
}

// spec: CUA-016
#[tokio::test]
async fn doctor_check_cua_branches_reports_ok_and_fails_prod_local_desktop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ok_cfg = dir.path().join("gap-cua-ok.toml");
    std::fs::write(
        &ok_cfg,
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
    .expect("write ok cfg");
    let (code_ok, out_ok, err_ok) =
        run_gap_full(&["doctor", "--config", ok_cfg.to_str().expect("utf8 path")]).await;
    assert_eq!(code_ok, 0, "doctor ok failed: out={out_ok} err={err_ok}");
    assert!(
        out_ok.contains("branches.cua") && out_ok.contains("2 browser/computer branch(es) pass"),
        "missing branches.cua ok line: {out_ok}"
    );

    let bad_cfg = dir.path().join("gap-cua-bad.toml");
    std::fs::write(
        &bad_cfg,
        r#"
profile = "prod"

[[branches]]
id = "desk"
protocol = "computer"
[branches.computer]
isolation = "local_desktop"
allow_local_desktop = true
allowed_apps = ["Notes"]
"#,
    )
    .expect("write bad cfg");
    let (code_bad, out_bad, _err_bad) =
        run_gap_full(&["doctor", "--config", bad_cfg.to_str().expect("utf8 path")]).await;
    assert_ne!(
        code_bad, 0,
        "prod local_desktop must fail doctor: {out_bad}"
    );
    assert!(
        out_bad.contains("local_desktop"),
        "doctor failure should mention local_desktop: {out_bad}"
    );
}

// spec: OPT-006, OPT-007, OPT-016
#[tokio::test]
async fn doctor_check_adaptive_engine_reports_json_and_rejects_invalid_bounds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ok_cfg = dir.path().join("gap-engine-ok.toml");
    std::fs::write(
        &ok_cfg,
        r#"
profile = "dev"

[engine]
bloom_semi_join = true
idempotency_shield = true
quantized_vector_mode = "sq8"
redactor_automaton = true
cedar_bitset_eval = true
slot_pool_ring = true
"#,
    )
    .expect("write ok engine config");
    let (code_ok, out_ok, err_ok) = run_gap_full(&[
        "--json",
        "doctor",
        "--config",
        ok_cfg.to_str().expect("utf8 path"),
    ])
    .await;
    assert_eq!(code_ok, 0, "doctor ok failed: out={out_ok} err={err_ok}");
    let parsed: serde_json::Value = serde_json::from_str(&out_ok).expect("valid doctor json");
    let checks = parsed["checks"].as_array().expect("checks array");
    let entry = checks
        .iter()
        .find(|c| c["id"] == "engine.adaptive")
        .expect("engine.adaptive check present");
    assert_eq!(entry["status"], "ok");
    let msg = entry["message"].as_str().expect("message string");
    for token in [
        "simd_tier=",
        "cache_line_bytes=",
        "logical_cores=",
        "recommended_hot_shards=",
        "recommended_bg_threads=",
        "quantized_vector_mode=sq8",
        "unsafe_policy=forbid",
    ] {
        assert!(msg.contains(token), "missing `{token}` in `{msg}`");
    }

    let bad_cfg = dir.path().join("gap-engine-bad.toml");
    std::fs::write(
        &bad_cfg,
        r#"
profile = "dev"

[engine]
bloom_fpr = 0.99
"#,
    )
    .expect("write bad engine config");
    let (code_bad, _out_bad, _err_bad) =
        run_gap_full(&["doctor", "--config", bad_cfg.to_str().expect("utf8 path")]).await;
    assert_ne!(code_bad, 0, "invalid [engine].bloom_fpr must fail doctor");
}
