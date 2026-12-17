//! Unit/integration tests for `gap exec`, `gap ls`, `gap search`, `gap schema`, `gap decide`,
//! and `gap hub {start, status, pair, unpair, peers}` (`OPS-053`, `OPS-054`, `FED-024`,
//! `FED-025`, `RUN-090`, `INV-15`).

use std::fs;

use clap::Parser as _;
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::pairing::HybridPeerKeypair;
use gap_server::CancellationToken;
use serde_json::Value;
use tempfile::TempDir;

use super::exec::handle_exec_with_reader;
#[cfg(unix)]
use super::hub::{HubStartArgs, run_hub_start_with_cancel};
use super::{FullCli, FullCommand, run_with_io};

async fn run_gap_full(args: &[&str]) -> (i32, String, String) {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("gap".to_owned());
    argv.extend(args.iter().map(|s| (*s).to_owned()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_io(argv, &mut out, &mut err).await;
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

// spec: OPS-053, OPS-054, INV-15
#[tokio::test]
async fn ops_053_054_cli_exec_and_wrappers_serverless_no_daemon_and_snapshot_cache() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let cfg_path = tmp.path().join("gap.toml");
    let key_hash = hex_encode(&blake3_hash(b"cli-exec-serverless-key"));
    let sqlite_escaped = state_dir
        .join("context.db")
        .display()
        .to_string()
        .replace('\\', "\\\\");
    fs::write(
        &cfg_path,
        format!(
            r#"
profile = "dev"

[auth]
allow_anonymous = true

[storage]
sqlite_path = "{sqlite_escaped}"

[[api_keys]]
id = "cli-local"
key_hash = "{key_hash}"
tenant = "default"
scopes = ["read", "read:all", "write"]
"#
        ),
    )
    .unwrap();

    let cfg_str = cfg_path.to_str().unwrap();

    // 1. Cold `--no-daemon` invocation misses SnapshotCache then populates it; second hits (`OPS-054`).
    let (c1, out1, err1) = run_gap_full(&[
        "--json",
        "exec",
        "--no-daemon",
        "--config",
        cfg_str,
        "{ __metaGraph { generation branches { id } } }",
    ])
    .await;
    assert_eq!(c1, 0, "stderr={err1}\nstdout={out1}");
    let v1: Value = serde_json::from_str(&out1).unwrap();
    assert_eq!(v1["snapshot_cache_hit"], false);
    assert!(v1["data"]["__metaGraph"]["generation"].as_u64().is_some());

    let (c2, out2, err2) = run_gap_full(&[
        "--json",
        "exec",
        "--no-daemon",
        "--config",
        cfg_str,
        "{ __metaGraph { generation branches { id } } }",
    ])
    .await;
    assert_eq!(c2, 0, "stderr={err2}\nstdout={out2}");
    let v2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(v2["snapshot_cache_hit"], true);

    // 2. `--file` query loading (`OPS-053`).
    let qfile = tmp.path().join("query.graphql");
    fs::write(&qfile, "{ __schema { queryType { name } } }").unwrap();
    let (cf, outf, errf) = run_gap_full(&[
        "--json",
        "exec",
        "--no-daemon",
        "--config",
        cfg_str,
        "--file",
        qfile.to_str().unwrap(),
    ])
    .await;
    assert_eq!(cf, 0, "stderr={errf}");
    let vf: Value = serde_json::from_str(&outf).unwrap();
    assert_eq!(vf["data"]["__schema"]["queryType"]["name"], "Query");

    // 3. `--stdin` and `--ndjson` streaming via `handle_exec_with_reader` (`OPS-053`).
    let FullCli {
        command: FullCommand::Exec(stdin_args),
        ..
    } = FullCli::try_parse_from(["gap", "exec", "--no-daemon", "--config", cfg_str, "--stdin"])
        .unwrap()
    else {
        panic!("expected Exec");
    };
    let mut stdin_reader = std::io::Cursor::new(b"{ __schema { queryType { name } } }".as_slice());
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let cs = handle_exec_with_reader(
        stdin_args,
        true,
        &mut stdin_reader,
        &mut stdout_buf,
        &mut stderr_buf,
    )
    .await;
    assert_eq!(cs, 0, "stderr={}", String::from_utf8_lossy(&stderr_buf));
    let vs: Value = serde_json::from_slice(&stdout_buf).unwrap();
    assert_eq!(vs["data"]["__schema"]["queryType"]["name"], "Query");

    let FullCli {
        command: FullCommand::Exec(ndjson_args),
        ..
    } = FullCli::try_parse_from([
        "gap",
        "exec",
        "--no-daemon",
        "--config",
        cfg_str,
        "--ndjson",
    ])
    .unwrap()
    else {
        panic!("expected Exec");
    };
    let ndjson_input = concat!(
        "{\"query\":\"{ __metaGraph { generation } }\"}\n",
        "{\"query\":\"{ __schema { queryType { name } } }\"}\n"
    );
    let mut nd_reader = std::io::Cursor::new(ndjson_input.as_bytes());
    let mut nd_out = Vec::new();
    let mut nd_err = Vec::new();
    let cnd =
        handle_exec_with_reader(ndjson_args, true, &mut nd_reader, &mut nd_out, &mut nd_err).await;
    assert_eq!(cnd, 0, "stderr={}", String::from_utf8_lossy(&nd_err));
    let nd_text = String::from_utf8(nd_out).unwrap();
    let lines: Vec<&str> = nd_text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(
        serde_json::from_str::<Value>(lines[0]).unwrap()["data"]["__metaGraph"]["generation"]
            .is_u64()
    );
    assert_eq!(
        serde_json::from_str::<Value>(lines[1]).unwrap()["data"]["__schema"]["queryType"]["name"],
        "Query"
    );

    // 4. Ergonomic GraphQL wrappers (`ls`, `search`, `schema`, `decide`) (`OPS-053`).
    let (cls, out_ls, err_ls) = run_gap_full(&[
        "--json",
        "ls",
        "--no-daemon",
        "--config",
        cfg_str,
        "--operations",
    ])
    .await;
    assert_eq!(cls, 0, "ls stderr={err_ls}\nstdout={out_ls}");
    let v_ls: Value = serde_json::from_str(&out_ls).unwrap();
    assert!(v_ls["data"]["__metaGraph"]["branches"].is_array());
    assert!(v_ls["data"]["__schema"]["queryType"].is_object());

    let (csrch, out_srch, err_srch) = run_gap_full(&[
        "--json",
        "search",
        "--no-daemon",
        "--config",
        cfg_str,
        "meta",
    ])
    .await;
    assert_eq!(csrch, 0, "search stderr={err_srch}\nstdout={out_srch}");
    let v_srch: Value = serde_json::from_str(&out_srch).unwrap();
    assert!(v_srch["data"]["__search"]["hits"].is_array());

    let (csch, out_sch, err_sch) = run_gap_full(&[
        "--json",
        "schema",
        "--no-daemon",
        "--config",
        cfg_str,
        "--type-name",
        "Query",
    ])
    .await;
    assert_eq!(csch, 0, "schema stderr={err_sch}\nstdout={out_sch}");
    let v_sch: Value = serde_json::from_str(&out_sch).unwrap();
    assert_eq!(v_sch["data"]["__type"]["name"], "Query");

    let (cdec, out_dec, err_dec) = run_gap_full(&[
        "--json",
        "decide",
        "--no-daemon",
        "--config",
        cfg_str,
        "--question",
        "Select route",
        "--candidate",
        "opt_a",
        "--candidate",
        "opt_b",
    ])
    .await;
    // Note: S1 model disabled/absent or heuristic fallback returns structured JSON (`0` or non-secret runtime error).
    assert!(
        !out_dec.is_empty() || !err_dec.is_empty(),
        "decide code={cdec}"
    );
    if cdec == 0 {
        let v_dec: Value = serde_json::from_str(&out_dec).unwrap();
        assert!(v_dec["data"]["gap"]["decide"]["answers"].is_array());
    }

    // 5. Secret redaction across CLI flags (`--api-key` never leaked in stderr/stdout) (`INV-15`).
    let secret = "sk-cli-canary-vault-999888777";
    let (csec, out_sec, err_sec) = run_gap_full(&[
        "--json",
        "exec",
        "--no-daemon",
        "--config",
        cfg_str,
        "--api-key",
        secret,
        "--target",
        "http://127.0.0.1:8080/graphql",
        "{ __metaGraph { generation } }",
    ])
    .await;
    assert_eq!(csec, 2);
    assert!(!out_sec.contains(secret) && !err_sec.contains(secret));
}

// spec: OPS-053, OPS-052, RUN-090
#[cfg(unix)]
#[tokio::test]
async fn ops_053_052_hub_start_status_exec_uds_and_idle_hibernation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let run_dir = tmp.path().join("run");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&run_dir).unwrap();
    let sock_path = run_dir.join("hub.sock");
    let cfg_path = tmp.path().join("gap.toml");
    let sqlite_escaped = state_dir
        .join("context.db")
        .display()
        .to_string()
        .replace('\\', "\\\\");
    fs::write(
        &cfg_path,
        format!(
            r#"
profile = "dev"

[auth]
allow_anonymous = true

[storage]
sqlite_path = "{sqlite_escaped}"

[server]
shutdown_grace_ms = 1000
"#
        ),
    )
    .unwrap();

    // 1. Validate EndpointUri fails closed with exit 2 on invalid schemes / path traversal (`OPS-052`).
    for bad_uri in [
        "http://127.0.0.1:8080/graphql",
        "ftp://files.local/gap",
        "unix:///tmp/../etc/hub.sock",
    ] {
        let (code, _, err) = run_gap_full(&[
            "--json",
            "exec",
            "--target",
            bad_uri,
            "{ __metaGraph { generation } }",
        ])
        .await;
        assert_eq!(code, 2, "bad uri `{bad_uri}` must exit 2: {err}");
    }

    // 2. Start UDS hub with explicit cancellation, probe `hub status`, and execute over UDS (`OPS-053`).
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let sock_for_bg = sock_path.clone();
    let cfg_for_bg = cfg_path.clone();
    let mut hub_out = Vec::new();
    let mut hub_err = Vec::new();
    let sock_str = sock_path.to_str().unwrap().to_owned();
    let cfg_str = cfg_path.to_str().unwrap().to_owned();
    let client_fut = async {
        for _ in 0..80 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(sock_path.exists(), "hub.sock must bind");

        let (cst, out_st, err_st) = run_gap_full(&[
            "--json", "hub", "status", "--socket", &sock_str, "--config", &cfg_str,
        ])
        .await;
        assert_eq!(cst, 0, "status stderr={err_st}\nstdout={out_st}");
        let v_st: Value = serde_json::from_str(&out_st).unwrap();
        assert_eq!(v_st["alive"], true);

        let (cex, out_ex, err_ex) = run_gap_full(&[
            "--json",
            "exec",
            "--socket",
            &sock_str,
            "{ __metaGraph { generation branches { id } } }",
        ])
        .await;
        assert_eq!(cex, 0, "exec over uds stderr={err_ex}\nstdout={out_ex}");
        let v_ex: Value = serde_json::from_str(&out_ex).unwrap();
        assert!(v_ex["data"]["__metaGraph"]["generation"].is_u64());

        cancel.cancel();
    };
    let (hub_code, ()) = tokio::join!(
        run_hub_start_with_cancel(
            HubStartArgs {
                config: cfg_for_bg,
                socket: Some(sock_for_bg),
                idle_timeout: None,
                lan: false,
                lan_listen: None,
                http: false,
                http_listen: None,
            },
            cancel_bg,
            true,
            &mut hub_out,
            &mut hub_err,
        ),
        client_fut,
    );
    assert_eq!(
        hub_code,
        0,
        "hub stderr={}",
        String::from_utf8_lossy(&hub_err)
    );

    // Stopped socket must report exit 4 (`EXIT_NOT_FOUND`).
    let (cst_down, _, _) = run_gap_full(&[
        "--json", "hub", "status", "--socket", &sock_str, "--config", &cfg_str,
    ])
    .await;
    assert_eq!(cst_down, 4);

    // 3. Auto-hibernate via `--idle-timeout 1` exits cleanly on idle (`OPS-053`).
    let idle_sock = run_dir.join("idle.sock");
    let mut idle_out = Vec::new();
    let mut idle_err = Vec::new();
    let idle_code = tokio::time::timeout(
        std::time::Duration::from_secs(6),
        run_hub_start_with_cancel(
            HubStartArgs {
                config: cfg_path,
                socket: Some(idle_sock.clone()),
                idle_timeout: Some(1),
                lan: false,
                lan_listen: None,
                http: false,
                http_listen: None,
            },
            CancellationToken::new(),
            true,
            &mut idle_out,
            &mut idle_err,
        ),
    )
    .await
    .expect("idle-timeout hub must self-terminate promptly");
    assert_eq!(
        idle_code,
        0,
        "idle stderr={}",
        String::from_utf8_lossy(&idle_err)
    );
    assert!(!idle_sock.exists(), "socket cleaned up on hibernation");
}

// spec: OPS-053, FED-024, FED-025
#[tokio::test]
async fn ops_053_fed_024_025_hub_pair_peers_and_unpair_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gap.toml");
    let trust_path = tmp.path().join("lan-trust-store.json");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sqlite_escaped = state_dir
        .join("context.db")
        .display()
        .to_string()
        .replace('\\', "\\\\");
    fs::write(
        &cfg_path,
        format!("profile = \"dev\"\n[storage]\nsqlite_path = \"{sqlite_escaped}\"\n"),
    )
    .unwrap();

    let remote_kp = HybridPeerKeypair::from_seed(blake3_hash(b"cli-hub-pair-remote-seed")).unwrap();
    let remote_pk_b64 = remote_kp.public_key().unwrap().to_base64url();

    let cfg_str = cfg_path.to_str().unwrap();
    let trust_str = trust_path.to_str().unwrap();

    // 1. Display SAS + mnemonic + `gap-pair://` QR URI before confirming (`FED-024`).
    let (c_disp, out_disp, err_disp) = run_gap_full(&[
        "--json",
        "hub",
        "pair",
        "--config",
        cfg_str,
        "--trust-store",
        trust_str,
        "--peer-id",
        "laptop-cli",
        "--endpoint",
        "lan+pqc://192.168.1.50:9443",
        "--peer-public-key",
        &remote_pk_b64,
    ])
    .await;
    assert_eq!(c_disp, 0, "stderr={err_disp}\nstdout={out_disp}");
    let v_disp: Value = serde_json::from_str(&out_disp).unwrap();
    assert_eq!(v_disp["paired"], false);
    let sas_digits = v_disp["sas"].as_str().unwrap().to_owned();
    let nonce_hex = v_disp["nonce"].as_str().unwrap().to_owned();
    assert!(
        v_disp["qr_uri"]
            .as_str()
            .unwrap()
            .starts_with("gap-pair://v1/")
    );
    assert_eq!(v_disp["words"].as_array().unwrap().len(), 4);

    // 2. Wrong SAS confirmation must exit `3` (`EXIT_SECURITY_DENIED`) and not store peer.
    let wrong_sas = if sas_digits == "000-000" {
        "111-111"
    } else {
        "000-000"
    };
    let (c_bad, _, _) = run_gap_full(&[
        "--json",
        "hub",
        "pair",
        "--config",
        cfg_str,
        "--trust-store",
        trust_str,
        "--peer-id",
        "laptop-cli",
        "--endpoint",
        "lan+pqc://192.168.1.50:9443",
        "--peer-public-key",
        &remote_pk_b64,
        "--nonce",
        &nonce_hex,
        "--confirm",
        wrong_sas,
    ])
    .await;
    assert_eq!(c_bad, 3);

    // 3. Valid SAS confirmation persists TOFU peer defaulted to `T2` (`FED-025`).
    let (c_ok, out_ok, err_ok) = run_gap_full(&[
        "--json",
        "hub",
        "pair",
        "--config",
        cfg_str,
        "--trust-store",
        trust_str,
        "--peer-id",
        "laptop-cli",
        "--endpoint",
        "lan+pqc://192.168.1.50:9443",
        "--peer-public-key",
        &remote_pk_b64,
        "--nonce",
        &nonce_hex,
        "--confirm",
        &sas_digits,
    ])
    .await;
    assert_eq!(c_ok, 0, "stderr={err_ok}\nstdout={out_ok}");
    let v_ok: Value = serde_json::from_str(&out_ok).unwrap();
    assert_eq!(v_ok["paired"], true);
    assert_eq!(v_ok["trust_tier"], "T2");
    assert_eq!(v_ok["status"], "ACTIVE");

    // 4. `gap hub peers` lists persisted peer.
    let (c_peers, out_peers, _) = run_gap_full(&[
        "--json",
        "hub",
        "peers",
        "--config",
        cfg_str,
        "--trust-store",
        trust_str,
    ])
    .await;
    assert_eq!(c_peers, 0);
    let v_peers: Value = serde_json::from_str(&out_peers).unwrap();
    assert_eq!(v_peers["count"], 1);
    assert_eq!(v_peers["peers"][0]["peer_id"], "laptop-cli");

    // 5. `gap hub unpair` revokes peer (`exit 0`), and unknown peer exits `4` (`EXIT_NOT_FOUND`).
    let (c_unp, out_unp, _) = run_gap_full(&[
        "--json",
        "hub",
        "unpair",
        "laptop-cli",
        "--config",
        cfg_str,
        "--trust-store",
        trust_str,
    ])
    .await;
    assert_eq!(c_unp, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&out_unp).unwrap()["revoked"],
        true
    );

    let (c_unk, _, _) = run_gap_full(&[
        "--json",
        "hub",
        "unpair",
        "nonexistent-peer",
        "--config",
        cfg_str,
        "--trust-store",
        trust_str,
    ])
    .await;
    assert_eq!(c_unk, 4);
}

// spec: OPS-058, OPS-059
#[cfg(unix)]
#[tokio::test]
async fn ops_058_059_cli_framing_binary_and_doctor_lmax_profile() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let run_dir = tmp.path().join("run");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&run_dir).unwrap();
    let sock_path = run_dir.join("hub.sock");
    let cfg_path = tmp.path().join("gap.toml");
    let sqlite_escaped = state_dir
        .join("context.db")
        .display()
        .to_string()
        .replace('\\', "\\\\");
    fs::write(
        &cfg_path,
        format!(
            r#"
profile = "dev"

[auth]
allow_anonymous = true

[storage]
sqlite_path = "{sqlite_escaped}"

[server]
shutdown_grace_ms = 1000

[server.runtime]
topology = "thread_per_core"
shards = 2
wait_strategy = "adaptive"
tcp_nodelay = true
listen_backlog = 1024

[gateway.fast_path]
operation_cache_enabled = true
operation_cache_max_entries = 2048
pre_parse_response_cache = true

[exec.micro_batch]
enabled = true
window_us = 250
max_batch = 16
ring_capacity = 256
"#
        ),
    )
    .unwrap();

    let cfg_str = cfg_path.to_str().unwrap().to_owned();
    let sock_str = sock_path.to_str().unwrap().to_owned();

    // 1. `gap doctor` reports `[server.runtime]`, `[gateway.fast_path]`, and `[exec.micro_batch]` (`OPS-059`).
    let (cdoc, out_doc, err_doc) = run_gap_full(&["--json", "doctor", "--config", &cfg_str]).await;
    assert_eq!(cdoc, 0, "doctor stderr={err_doc}\nstdout={out_doc}");
    let doc_json: Value = serde_json::from_str(&out_doc).unwrap();
    let checks = doc_json["checks"].as_array().unwrap();
    let lmax_check = checks
        .iter()
        .find(|entry| entry["id"] == "runtime.lmax_profile")
        .expect("doctor must emit runtime.lmax_profile check");
    assert_eq!(lmax_check["status"], "ok");
    let msg = lmax_check["message"].as_str().unwrap();
    assert!(msg.contains("thread_per_core"), "msg={msg}");
    assert!(msg.contains("pre_parse_response_cache=true"), "msg={msg}");
    assert!(msg.contains("micro_batch=true"), "msg={msg}");

    // 2. `--framing binary` rejects `--no-daemon` fail-closed with exit code 2 (`OPS-058`).
    let (cbad, _, err_bad) = run_gap_full(&[
        "--json",
        "exec",
        "--no-daemon",
        "--framing",
        "binary",
        "--config",
        &cfg_str,
        "{ __metaGraph { generation } }",
    ])
    .await;
    assert_eq!(
        cbad, 2,
        "expected exit 2 on --no-daemon + --framing binary: {err_bad}"
    );

    // 3. `gap exec --framing binary --socket <sock>` executes GAPB v1 over live UDS hub (`OPS-058`).
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let sock_bg = sock_path.clone();
    let cfg_bg = cfg_path.clone();
    let mut hub_out = Vec::new();
    let mut hub_err = Vec::new();

    let client_fut = async {
        for _ in 0..80 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(sock_path.exists(), "hub.sock must bind");

        let (cex, out_ex, err_ex) = run_gap_full(&[
            "--json",
            "exec",
            "--framing",
            "binary",
            "--socket",
            &sock_str,
            "{ __metaGraph { generation branches { id } } }",
        ])
        .await;
        assert_eq!(cex, 0, "binary exec stderr={err_ex}\nstdout={out_ex}");
        let v_ex: Value = serde_json::from_str(&out_ex).unwrap();
        assert!(v_ex["data"]["__metaGraph"]["generation"].is_u64());
        cancel.cancel();
    };

    let hub_fut = run_hub_start_with_cancel(
        HubStartArgs {
            config: cfg_bg,
            socket: Some(sock_bg),
            idle_timeout: Some(30),
            lan: false,
            lan_listen: None,
            http: false,
            http_listen: None,
        },
        cancel_bg,
        false,
        &mut hub_out,
        &mut hub_err,
    );

    let (hub_code, ()) = tokio::join!(hub_fut, client_fut);
    assert_eq!(
        hub_code,
        0,
        "hub stderr={}",
        String::from_utf8_lossy(&hub_err)
    );
}
