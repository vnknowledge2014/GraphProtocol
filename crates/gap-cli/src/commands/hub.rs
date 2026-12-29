//! Local hub lifecycle (`gap hub start`/`serve` with `--idle-timeout` auto-hibernation,
//! `status`, `pair`, `unpair`/`revoke`, and `peers`) (`OPS-053`, `FED-020`..`FED-027`, `INV-15`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
#[cfg(unix)]
use gap_core::traits::GraphqlRequest;
use gap_core::transport_mode::{EndpointUri, TransportModesConfig};
use gap_sec::crypto::{hex_decode, hex_encode};
use gap_sec::pairing::{
    HybridPeerPublicKey, LanTrustStore, PairedPeerRecord, SasConfirmation, SasPairingRequest,
    SignedPairingToken, derive_sas, generate_pairing_nonce,
};
use gap_server::{
    CancellationToken, EmbeddedGatewayBuilder, ServerFile, TransportMetrics,
    TransportModesStatusSnapshot,
};
#[cfg(unix)]
use serde_json::Map as JsonMap;
use serde_json::{Value, json};

#[cfg(unix)]
use gap_server::local_ipc::LocalIpcClient;

use super::peer::{
    build_cli_redactor, ensure_private_dir, format_fingerprint_preview, format_pairing_error,
    load_or_create_lan_identity_in, now_timestamp, redact_json_value,
    resolve_default_hub_socket_path, resolve_gap_home_dir, resolve_trust_store_path,
    trust_tier_label,
};
use super::{
    EXIT_CONFIG_ERROR, EXIT_NOT_FOUND, EXIT_OK, EXIT_RUNTIME_ERROR, EXIT_SECURITY_DENIED, emit_err,
    emit_json,
};

const HUB_STATUS_FILENAME: &str = "hub-status.json";
const DEFAULT_QR_TTL_MS: i64 = 300_000;

/// Arguments for `gap hub` (`OPS-053`).
#[derive(Debug, Args)]
pub struct HubCmdArgs {
    /// Hub lifecycle subcommand.
    #[command(subcommand)]
    pub action: HubSubCmd,
}

/// Subcommands under `gap hub`.
#[derive(Debug, Subcommand)]
pub enum HubSubCmd {
    /// Start the auto-hibernating UDS (plus optional LAN/HTTP) broker (`OPS-053`).
    #[command(alias = "serve")]
    Start(HubStartArgs),

    /// Query live hub socket health, active modes, and paired LAN peers (`OPS-053`).
    Status(HubStatusArgs),

    /// Display SAS `NNN-NNN`/mnemonic/`gap-pair://` URI or confirm TOFU LAN peer pairing (`FED-024`).
    Pair(HubPairArgs),

    /// Revoke a paired LAN peer immediately (`FED-025`).
    #[command(alias = "revoke")]
    Unpair(HubUnpairArgs),

    /// List all paired, quarantined, and revoked LAN peer records (`FED-024`, `FED-025`).
    Peers(HubPeersArgs),
}

/// Arguments for `gap hub start` / `gap hub serve`.
#[derive(Debug, Clone, Args)]
pub struct HubStartArgs {
    /// Path to `gap.toml` configuration file.
    #[arg(long, short = 'c', default_value = "gap.toml")]
    pub config: PathBuf,

    /// Override Unix socket path (defaults to config `local_ipc.unix_socket` or `~/.gap/run/hub.sock`).
    #[arg(long, short = 's')]
    pub socket: Option<PathBuf>,

    /// Auto-hibernate and shut down cleanly after `N` idle seconds with zero active connections (`OPS-053`).
    #[arg(long)]
    pub idle_timeout: Option<u64>,

    /// Enable offline hybrid PQC LAN mesh alongside local IPC (`FED-023`).
    #[arg(long)]
    pub lan: bool,

    /// Optional explicit bind address for `offline_lan` (`<ip>:<port>`).
    #[arg(long)]
    pub lan_listen: Option<SocketAddr>,

    /// Enable HTTP server mode alongside local IPC (`OPS-050`).
    #[arg(long)]
    pub http: bool,

    /// Optional explicit HTTP bind override (`<ip>:<port>`).
    #[arg(long)]
    pub http_listen: Option<SocketAddr>,
}

/// Arguments for `gap hub status`.
#[derive(Debug, Clone, Args)]
pub struct HubStatusArgs {
    /// Unix socket path to probe (defaults to `~/.gap/run/hub.sock` or `$GAP_HUB_SOCKET`).
    #[arg(long, short = 's')]
    pub socket: Option<PathBuf>,

    /// Path to `gap.toml` for resolving `state_dir` and `trust_store`.
    #[arg(long, short = 'c', default_value = "gap.toml")]
    pub config: PathBuf,

    /// Explicit `lan-trust-store.json` override.
    #[arg(long)]
    pub trust_store: Option<PathBuf>,

    /// Probe timeout in milliseconds.
    #[arg(long, default_value_t = 2_000)]
    pub timeout_ms: u64,
}

/// Arguments for `gap hub pair`.
#[derive(Debug, Clone, Args)]
pub struct HubPairArgs {
    /// Logical identifier of the remote LAN peer (`[A-Za-z0-9][A-Za-z0-9._-]{0,62}`).
    #[arg(long)]
    pub peer_id: Option<String>,

    /// Target LAN peer endpoint URI (`lan+pqc://...`, `https://...`, `h3://...`).
    #[arg(long)]
    pub endpoint: Option<String>,

    /// Remote peer's base64url-encoded hybrid `ML-DSA-65 + Ed25519` public key (`1,984` bytes).
    #[arg(long)]
    pub peer_public_key: Option<String>,

    /// 6-digit SAS (`NNN-NNN`) or 4-word mnemonic (`w1-w2-w3-w4`) to confirm & pin TOFU pairing.
    #[arg(long)]
    pub confirm: Option<String>,

    /// 64-char hex nonce displayed during `gap hub pair` preview when completing `--confirm`.
    #[arg(long)]
    pub nonce: Option<String>,

    /// Complete pairing from an offline signed `gap-pair://v1/...` QR URI (`FED-024`).
    #[arg(long)]
    pub qr_uri: Option<String>,

    /// Optional explicit LAN IP pinned for DNS-independent validation (`FED-026`).
    #[arg(long)]
    pub pinned_ip: Option<IpAddr>,

    /// Path to `gap.toml` used to derive `state_dir` / hub identity when available.
    #[arg(long, short = 'c', default_value = "gap.toml")]
    pub config: PathBuf,

    /// Explicit `lan-trust-store.json` path override.
    #[arg(long)]
    pub trust_store: Option<PathBuf>,

    /// Issue a signed QR pairing token pointing at `--peer-public-key` with this local URI.
    #[arg(long)]
    pub local_endpoint: Option<String>,
}

/// Arguments for `gap hub unpair` / `gap hub revoke`.
#[derive(Debug, Clone, Args)]
pub struct HubUnpairArgs {
    /// Peer identifier to revoke from `LanTrustStore`.
    pub peer_id: String,

    /// Path to `gap.toml` for resolving default trust store location.
    #[arg(long, short = 'c', default_value = "gap.toml")]
    pub config: PathBuf,

    /// Explicit `lan-trust-store.json` override.
    #[arg(long)]
    pub trust_store: Option<PathBuf>,
}

/// Arguments for `gap hub peers`.
#[derive(Debug, Clone, Args)]
pub struct HubPeersArgs {
    /// Path to `gap.toml` for resolving default trust store location.
    #[arg(long, short = 'c', default_value = "gap.toml")]
    pub config: PathBuf,

    /// Explicit `lan-trust-store.json` override.
    #[arg(long)]
    pub trust_store: Option<PathBuf>,
}

/// Dispatches `gap hub` subcommands (`start`/`serve`, `status`, `pair`, `unpair`/`revoke`, `peers`).
pub async fn handle_hub(
    cmd: HubCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.action {
        HubSubCmd::Start(args) => {
            let cancel = CancellationToken::new();
            let sig_cancel = cancel.clone();
            tokio::spawn(async move {
                let _ = wait_for_os_shutdown().await;
                sig_cancel.cancel();
            });
            run_hub_start_with_cancel(args, cancel, json_mode, stdout, stderr).await
        }
        HubSubCmd::Status(args) => handle_hub_status(args, json_mode, stdout, stderr).await,
        HubSubCmd::Pair(args) => handle_hub_pair(args, json_mode, stdout, stderr),
        HubSubCmd::Unpair(args) => handle_hub_unpair(args, json_mode, stdout, stderr),
        HubSubCmd::Peers(args) => handle_hub_peers(args, json_mode, stdout, stderr),
    }
}

/// Runs `gap hub start` until `cancel` is triggered or `--idle-timeout` elapses with no activity.
pub async fn run_hub_start_with_cancel(
    args: HubStartArgs,
    cancel: CancellationToken,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let redactor = build_cli_redactor(None);
    let server_file = if args.config.exists() {
        match ServerFile::load(&args.config) {
            Ok(sf) => sf,
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    &redactor.redact_text(&err.to_string()),
                );
            }
        }
    } else {
        return emit_err(
            stderr,
            json_mode,
            EXIT_NOT_FOUND,
            &format!("config file not found: `{}`", args.config.display()),
        );
    };

    let sf_redactor = Arc::clone(server_file.secret_redactor());
    let gateway = match EmbeddedGatewayBuilder::from_server_file(server_file)
        .build()
        .await
    {
        Ok(gw) => gw,
        Err(err) => {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &sf_redactor.redact_text(&err.to_string()),
            );
        }
    };

    let socket_path = args
        .socket
        .or_else(|| {
            gateway
                .assembled()
                .config
                .transport_modes
                .local_ipc
                .unix_socket
                .as_deref()
                .map(|raw| PathBuf::from(raw.strip_prefix("unix://").unwrap_or(raw)))
        })
        .unwrap_or_else(resolve_default_hub_socket_path);

    if let Some(parent) = socket_path.parent()
        && let Err(err) = ensure_private_dir(parent)
    {
        return emit_err(stderr, json_mode, err.exit_code, &err.message);
    }

    let mut modes = TransportModesConfig {
        local_ipc: gateway.assembled().config.transport_modes.local_ipc.clone(),
        offline_lan: gateway
            .assembled()
            .config
            .transport_modes
            .offline_lan
            .clone(),
        http_server: gateway
            .assembled()
            .config
            .transport_modes
            .http_server
            .clone(),
    };
    modes.local_ipc.enabled = true;
    modes.local_ipc.unix_socket = Some(socket_path.to_string_lossy().into_owned());

    if args.lan || args.lan_listen.is_some() {
        modes.offline_lan.enabled = true;
        if let Some(addr) = args.lan_listen {
            modes.offline_lan.listen = addr.to_string();
        }
    }
    if args.http || args.http_listen.is_some() {
        modes.http_server.enabled = true;
        if let Some(addr) = args.http_listen {
            modes.http_server.listen_override = Some(addr.to_string());
        }
    } else if !args.config.exists() {
        modes.http_server.enabled = false;
    } else if !gateway.assembled().config.transport_modes.local_ipc.enabled && !args.http {
        // Default `gap hub start` prioritizes UDS local IPC unless `--http` or config opted in.
        modes.http_server.enabled = false;
    }

    let snapshot = match gateway.set_transport_modes(modes).await {
        Ok(s) => s,
        Err(err) => {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &sf_redactor.redact_text(&err.to_string()),
            );
        }
    };

    let status_file_path = resolve_hub_status_file_path(&socket_path);
    write_hub_status_file(&status_file_path, &snapshot, &gateway);

    let startup_val = json!({
        "status": "running",
        "pid": std::process::id(),
        "local_ipc": snapshot.local_ipc,
        "offline_lan": snapshot.offline_lan,
        "http_server": snapshot.http_server,
        "active_mode_count": snapshot.active_mode_count,
        "paired_peers": snapshot.paired_peers,
        "idle_timeout_secs": args.idle_timeout,
        "snapshot_cache_hit": gateway.snapshot_cache_status().from_cache,
    });
    if json_mode {
        let _ = emit_json(stdout, stderr, &startup_val);
    } else {
        let _ = writeln!(
            stdout,
            "gap hub started (modes={}, local_ipc={})",
            snapshot.active_mode_count,
            snapshot
                .local_ipc
                .bound_endpoint
                .as_deref()
                .unwrap_or("disabled")
        );
    }
    let _ = stdout.flush();

    let metrics = Arc::clone(&gateway.assembled().app_state.metrics);
    let snap_gen = gateway.assembled().snapshot_handle.generation();
    let mut last_metrics_digest = blake3_snapshot_metrics(&metrics, snap_gen);
    let mut last_activity = Instant::now();
    let mut hibernated = false;

    loop {
        if cancel.is_cancelled() {
            break;
        }
        if let Some(idle_secs) = args.idle_timeout {
            let live = gateway.transport_controller().status();
            let cur_active = live.local_ipc.active_connections
                + live.offline_lan.active_connections
                + live.http_server.active_connections
                + usize::try_from(metrics.in_flight()).unwrap_or(0);
            let cur_digest = blake3_snapshot_metrics(&metrics, snap_gen);
            if cur_active > 0 || cur_digest != last_metrics_digest {
                last_activity = Instant::now();
                last_metrics_digest = cur_digest;
            } else if last_activity.elapsed() >= Duration::from_secs(idle_secs) {
                hibernated = true;
                break;
            }
        }
        tokio::select! {
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    gateway.transport_controller().shutdown().await;
    let _ = fs::remove_file(&status_file_path);

    if hibernated {
        tracing::info!(idle_timeout_secs = ?args.idle_timeout, "gap hub auto-hibernated on idle timeout");
    }
    EXIT_OK
}

async fn handle_hub_status(
    args: HubStatusArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let redactor = build_cli_redactor(None);
    let socket_path = args.socket.unwrap_or_else(resolve_default_hub_socket_path);
    let status_file_path = resolve_hub_status_file_path(&socket_path);
    let trust_path = resolve_trust_store_path(args.trust_store.as_deref(), &args.config);
    let paired_peers = LanTrustStore::open(&trust_path)
        .map(|s| s.len())
        .unwrap_or(0);

    let file_status: Option<Value> = fs::read_to_string(&status_file_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    #[cfg(unix)]
    let (alive, generation, probe_error) = {
        let timeout = Duration::from_millis(args.timeout_ms.max(1));
        let probe_res = tokio::time::timeout(timeout, async {
            let mut client = LocalIpcClient::connect_unix(&socket_path).await?;
            let req = GraphqlRequest {
                query: Some("{ __metaGraph { generation } }".to_owned()),
                operation_name: None,
                variables: JsonMap::new(),
                extensions: JsonMap::new(),
            };
            client.execute(&req).await
        })
        .await;
        match probe_res {
            Ok(Ok(resp)) => {
                let snap_gen = resp
                    .data
                    .as_ref()
                    .and_then(|d| d.pointer("/__metaGraph/generation"))
                    .and_then(Value::as_u64);
                (resp.errors.is_empty(), snap_gen, None)
            }
            Ok(Err(err)) => (false, None, Some(redactor.redact_text(&err.to_string()))),
            Err(_) => (false, None, Some("hub probe timed out".to_owned())),
        }
    };
    #[cfg(not(unix))]
    let (alive, generation, probe_error): (bool, Option<u64>, Option<String>) = (
        false,
        None,
        Some("Unix domain socket probe unavailable on this OS".to_owned()),
    );

    let mut payload = json!({
        "alive": alive,
        "socket_path": socket_path.display().to_string(),
        "snapshot_generation": generation,
        "paired_peers": paired_peers,
        "trust_store_path": trust_path.display().to_string(),
        "modes": file_status.as_ref().and_then(|v| v.get("modes")).cloned(),
    });
    if let Some(ref err_msg) = probe_error
        && let Value::Object(ref mut map) = payload
    {
        map.insert("error".to_owned(), Value::String(err_msg.clone()));
    }
    redact_json_value(&redactor, &mut payload);

    if json_mode {
        let _ = emit_json(stdout, stderr, &payload);
    } else if alive {
        let _ = writeln!(
            stdout,
            "hub: alive (socket={}, generation={}, paired_peers={paired_peers})",
            socket_path.display(),
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string()),
        );
    } else {
        let _ = writeln!(
            stderr,
            "hub: offline (socket={}, reason={})",
            socket_path.display(),
            probe_error.as_deref().unwrap_or("unreachable")
        );
    }

    if alive { EXIT_OK } else { EXIT_NOT_FOUND }
}

fn handle_hub_pair(
    args: HubPairArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let redactor = build_cli_redactor(None);
    let trust_path = resolve_trust_store_path(args.trust_store.as_deref(), &args.config);
    let identity_dir = resolve_gap_home_dir();
    let (local_identity, local_node_id) =
        match resolve_pairing_identity(&args.config, &identity_dir) {
            Ok(pair) => pair,
            Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
        };
    let local_pk = match local_identity.public_key() {
        Ok(pk) => pk,
        Err(err) => {
            return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, err.message());
        }
    };

    // 1. Accept signed QR URI (`gap-pair://v1/...`) directly if `--qr-uri` was supplied.
    if let Some(ref qr_uri) = args.qr_uri {
        let mut store = match LanTrustStore::open(&trust_path) {
            Ok(s) => s,
            Err(err) => {
                let cli_err = format_pairing_error(&err, &redactor);
                return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
            }
        };
        let now = now_timestamp();
        let rec = match store.pair_with_qr_token(qr_uri, &local_pk, args.pinned_ip, now) {
            Ok(r) => r.clone(),
            Err(err) => {
                let cli_err = format_pairing_error(&err, &redactor);
                return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
            }
        };
        if let Err(err) = store.save() {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &redactor.redact_text(&err.to_string()),
            );
        }
        return emit_paired_record(&rec, json_mode, stdout, stderr, &redactor);
    }

    // 2. If `--peer-public-key` omitted, display local node identity for peer exchange.
    let Some(ref raw_remote_pk) = args.peer_public_key else {
        let mut val = json!({
            "node_id": local_node_id,
            "public_key": local_pk.to_base64url(),
            "fingerprint": local_pk.fingerprint().to_prefixed_string(),
            "trust_store": trust_path.display().to_string(),
        });
        redact_json_value(&redactor, &mut val);
        if json_mode {
            return emit_json(stdout, stderr, &val);
        }
        let _ = writeln!(stdout, "node_id: {local_node_id}");
        let _ = writeln!(
            stdout,
            "fingerprint: {}",
            local_pk.fingerprint().to_prefixed_string()
        );
        let _ = writeln!(stdout, "public_key: {}", local_pk.to_base64url());
        return EXIT_OK;
    };

    let remote_pk = match HybridPeerPublicKey::from_base64url(raw_remote_pk.trim()) {
        Ok(pk) => pk,
        Err(err) => {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!("invalid `--peer-public-key`: {}", err.message()),
            );
        }
    };

    let nonce_bytes: Vec<u8> = if let Some(ref hex_nonce) = args.nonce {
        match hex_decode(hex_nonce.trim()) {
            Ok(bytes) => bytes,
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    &format!("invalid `--nonce` hex: {err}"),
                );
            }
        }
    } else {
        match generate_pairing_nonce() {
            Ok(n) => n.to_vec(),
            Err(err) => return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, err.message()),
        }
    };

    // 3. Confirm & persist TOFU peer when `--confirm` is given (`FED-024`, `FED-025`).
    if let Some(ref confirm_raw) = args.confirm {
        let Some(ref peer_id) = args.peer_id else {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                "`--confirm` requires `--peer-id`",
            );
        };
        let Some(ref endpoint) = args.endpoint else {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                "`--confirm` requires `--endpoint` (e.g. `lan+pqc://192.168.1.50:9443`)",
            );
        };
        if EndpointUri::parse(endpoint).is_err() {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!("invalid pairing `--endpoint` URI `{endpoint}`"),
            );
        }
        let confirmation = parse_sas_confirmation(confirm_raw);
        let mut store = match LanTrustStore::open(&trust_path) {
            Ok(s) => s,
            Err(err) => {
                let cli_err = format_pairing_error(&err, &redactor);
                return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
            }
        };
        let req = SasPairingRequest {
            peer_id,
            endpoint,
            pinned_ip: args.pinned_ip,
            local_pk: &local_pk,
            remote_pk: &remote_pk,
            nonce: &nonce_bytes,
            confirmation,
        };
        let rec = match store.pair_with_sas(req, now_timestamp()) {
            Ok(r) => r.clone(),
            Err(err) => {
                let cli_err = format_pairing_error(&err, &redactor);
                return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
            }
        };
        if let Err(err) = store.save() {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &redactor.redact_text(&err.to_string()),
            );
        }
        return emit_paired_record(&rec, json_mode, stdout, stderr, &redactor);
    }

    // 4. Display SAS `NNN-NNN` + 4-word mnemonic + `gap-pair://v1/...` URI for verification (`FED-024`).
    let sas = match derive_sas(&local_pk, &remote_pk, &nonce_bytes) {
        Ok(s) => s,
        Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, err.message()),
    };

    let signed_qr = if let Some(ref local_ep) = args.local_endpoint {
        let peer_label = args.peer_id.as_deref().unwrap_or(&local_node_id);
        let now_ms = now_timestamp().unix_millis();
        match SignedPairingToken::issue(
            peer_label,
            local_ep,
            &local_identity,
            &remote_pk,
            nonce_bytes.clone(),
            now_ms,
            DEFAULT_QR_TTL_MS,
        ) {
            Ok(tok) => match tok.to_qr_uri() {
                Ok(uri) => Some(uri),
                Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, err.message()),
            },
            Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, err.message()),
        }
    } else {
        None
    };

    let display_qr = signed_qr.as_deref().unwrap_or(&sas.qr_uri);
    let mut payload = json!({
        "paired": false,
        "node_id": local_node_id,
        "local_fingerprint": local_pk.fingerprint().to_prefixed_string(),
        "remote_fingerprint": remote_pk.fingerprint().to_prefixed_string(),
        "sas": sas.digits,
        "mnemonic": sas.mnemonic,
        "words": sas.words,
        "qr_uri": display_qr,
        "nonce": hex_encode(&nonce_bytes),
    });
    redact_json_value(&redactor, &mut payload);
    if json_mode {
        return emit_json(stdout, stderr, &payload);
    }
    let _ = writeln!(stdout, "SAS:      {}", sas.digits);
    let _ = writeln!(stdout, "Mnemonic: {}", sas.mnemonic);
    let _ = writeln!(stdout, "QR URI:   {display_qr}");
    let _ = writeln!(stdout, "Nonce:    {}", hex_encode(&nonce_bytes));
    EXIT_OK
}

fn handle_hub_unpair(
    args: HubUnpairArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let redactor = build_cli_redactor(None);
    let trust_path = resolve_trust_store_path(args.trust_store.as_deref(), &args.config);
    let mut store = match LanTrustStore::open(&trust_path) {
        Ok(s) => s,
        Err(err) => {
            let cli_err = format_pairing_error(&err, &redactor);
            return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
        }
    };
    let revoked = match store.revoke(&args.peer_id) {
        Ok(r) => r,
        Err(err) => {
            let cli_err = format_pairing_error(&err, &redactor);
            return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
        }
    };
    if let Err(err) = store.save() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_RUNTIME_ERROR,
            &redactor.redact_text(&err.to_string()),
        );
    }
    let mut payload = json!({
        "revoked": true,
        "peer_id": revoked.peer_id,
        "endpoint": revoked.endpoint.as_str(),
        "purged_fingerprint": revoked.purged_fingerprint.to_prefixed_string(),
    });
    redact_json_value(&redactor, &mut payload);
    if json_mode {
        return emit_json(stdout, stderr, &payload);
    }
    let _ = writeln!(stdout, "revoked peer `{}`", revoked.peer_id);
    EXIT_OK
}

fn handle_hub_peers(
    args: HubPeersArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let redactor = build_cli_redactor(None);
    let trust_path = resolve_trust_store_path(args.trust_store.as_deref(), &args.config);
    let store = match LanTrustStore::open(&trust_path) {
        Ok(s) => s,
        Err(err) => {
            let cli_err = format_pairing_error(&err, &redactor);
            return emit_err(stderr, json_mode, cli_err.exit_code, &cli_err.message);
        }
    };

    let peers: Vec<Value> = store
        .list()
        .into_iter()
        .map(|rec| {
            json!({
                "peer_id": rec.peer_id,
                "endpoint": rec.endpoint.as_str(),
                "pinned_ip": rec.pinned_ip.map(|ip| ip.to_string()),
                "trust_tier": trust_tier_label(rec.trust_tier),
                "status": format!("{:?}", rec.status).to_ascii_uppercase(),
                "fingerprint": rec.fingerprint.to_prefixed_string(),
            })
        })
        .collect();
    let mut payload = json!({
        "count": peers.len(),
        "trust_store": trust_path.display().to_string(),
        "peers": peers,
    });
    redact_json_value(&redactor, &mut payload);
    if json_mode {
        return emit_json(stdout, stderr, &payload);
    }
    if peers.is_empty() {
        let _ = writeln!(stdout, "no paired LAN peers");
        return EXIT_OK;
    }
    for p in &peers {
        let pid = p["peer_id"].as_str().unwrap_or("-");
        let tier = p["trust_tier"].as_str().unwrap_or("T2");
        let st = p["status"].as_str().unwrap_or("-");
        let ep = p["endpoint"].as_str().unwrap_or("-");
        let fp = format_fingerprint_preview(p["fingerprint"].as_str().unwrap_or(""));
        let _ = writeln!(stdout, "{pid}\t{tier}\t{st}\t{ep}\t{fp}");
    }
    EXIT_OK
}

fn emit_paired_record(
    rec: &PairedPeerRecord,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    redactor: &gap_sec::vault::Redactor,
) -> i32 {
    let mut payload = json!({
        "paired": true,
        "peer_id": rec.peer_id,
        "endpoint": rec.endpoint.as_str(),
        "pinned_ip": rec.pinned_ip.map(|ip| ip.to_string()),
        "trust_tier": trust_tier_label(rec.trust_tier),
        "status": format!("{:?}", rec.status).to_ascii_uppercase(),
        "fingerprint": rec.fingerprint.to_prefixed_string(),
    });
    redact_json_value(redactor, &mut payload);
    if json_mode {
        return emit_json(stdout, stderr, &payload);
    }
    let _ = writeln!(
        stdout,
        "paired peer `{}` ({}) as {}",
        rec.peer_id,
        rec.endpoint.as_str(),
        trust_tier_label(rec.trust_tier)
    );
    EXIT_OK
}

fn parse_sas_confirmation(raw: &str) -> SasConfirmation {
    let trimmed = raw.trim();
    let digit_only = trimmed.chars().all(|c| c.is_ascii_digit() || c == '-')
        && trimmed.chars().filter(char::is_ascii_digit).count() == 6;
    if digit_only {
        SasConfirmation::Digits(trimmed.to_owned())
    } else {
        SasConfirmation::Mnemonic(trimmed.to_owned())
    }
}

fn resolve_pairing_identity(
    config_path: &Path,
    fallback_dir: &Path,
) -> Result<(gap_sec::pairing::HybridPeerKeypair, String), super::peer::CliExecError> {
    if config_path.exists()
        && let Ok(sf) = ServerFile::load(config_path)
    {
        let state_dir = gap_server::runtime_m8::resolve_state_dir(&sf);
        if let Ok((_sk, tenant_salt)) =
            gap_server::runtime_m8::load_or_create_signing_key(&sf, &state_dir)
        {
            let lan_seed = *gap_sec::crypto::blake3_hash(
                &[b"gap.lan.peer.identity.v1\0".as_slice(), &tenant_salt].concat(),
            )
            .as_slice()
            .try_into()
            .unwrap_or(&tenant_salt);
            let kp = gap_sec::pairing::HybridPeerKeypair::from_seed(lan_seed)
                .map_err(|e| super::peer::CliExecError::runtime(e.message().to_owned()))?;
            let fp = kp
                .fingerprint()
                .map_err(|e| super::peer::CliExecError::runtime(e.message().to_owned()))?;
            return Ok((kp, format!("hub-{}", &fp.to_hex()[..12])));
        }
    }
    load_or_create_lan_identity_in(fallback_dir, "lan-hub-identity.seed")
}

fn resolve_hub_status_file_path(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .map_or_else(resolve_gap_home_dir, Path::to_path_buf)
        .join(HUB_STATUS_FILENAME)
}

fn write_hub_status_file(
    path: &Path,
    snapshot: &TransportModesStatusSnapshot,
    gateway: &gap_server::EmbeddedGateway,
) {
    let payload = json!({
        "pid": std::process::id(),
        "modes": {
            "active_mode_count": snapshot.active_mode_count,
            "local_ipc": snapshot.local_ipc,
            "offline_lan": snapshot.offline_lan,
            "http_server": snapshot.http_server,
        },
        "paired_peers": snapshot.paired_peers,
        "snapshot_generation": gateway.assembled().snapshot_handle.generation(),
    });
    let Ok(bytes) = serde_json::to_vec_pretty(&payload) else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if ensure_private_dir(parent).is_err() {
        return;
    }
    let tmp = parent.join(format!(".{HUB_STATUS_FILENAME}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&tmp)
        && f.write_all(&bytes).is_ok()
        && f.sync_all().is_ok()
    {
        let _ = fs::rename(&tmp, path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

fn blake3_snapshot_metrics(metrics: &Arc<TransportMetrics>, snap_gen: u64) -> [u8; 32] {
    gap_sec::crypto::blake3_hash(metrics.render_prometheus(snap_gen).as_bytes())
}

async fn wait_for_os_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Keeps `EXIT_SECURITY_DENIED` linked cleanly for module symmetry.
#[allow(dead_code)]
const fn _exit_security_ref() -> i32 {
    EXIT_SECURITY_DENIED
}
