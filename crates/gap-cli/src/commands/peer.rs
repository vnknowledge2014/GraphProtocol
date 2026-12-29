//! Shared local/LAN/serverless target resolution, `EndpointUri` validation, secret redaction,
//! and unified GAP-QL execution helpers for `gap exec`, `gap ls`, `gap search`, `gap schema`,
//! `gap decide`, and `gap hub` (`OPS-052`, `OPS-053`, `OPS-054`, `FED-020`..`FED-027`, `INV-15`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, ValueEnum};
use gap_core::clock::{Clock, SystemClock};
use gap_core::config::{PqcTlsMode, Profile};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::{ErrorCode, GapError};
use gap_core::snapshot::TrustTier;
use gap_core::traits::{GraphqlRequest, GraphqlResponse};
use gap_core::transport_mode::{
    EndpointScheme, EndpointUri, OfflineLanModeConfig, TransportOrigin,
};
use gap_sec::crypto::{blake3_hash, hex_decode, hex_encode};
use gap_sec::egress::EgressPolicy;
use gap_sec::pairing::{HybridPeerKeypair, LanTrustStore, PairingError, generate_pairing_nonce};
use gap_sec::vault::{
    Redactor, SecretString as VaultSecretString, VaultError, read_secret_file_strict,
};
use gap_server::Bytes;
use gap_server::net_http_client::{HttpClient, HttpRequest};
use gap_server::net_lan_peer::{LanPeerRequest, LanPqcClient, LanPqcConfig};
use gap_server::net_tls::TlsClientConfig;
#[cfg(unix)]
use gap_server::proto_wire::GapWireHeader;
use gap_server::proto_wire::{DEFAULT_MAX_FRAME_BYTES, GapWireRequest};
use gap_server::{EmbeddedGatewayBuilder, ServerFile, Uuid};
use serde_json::{Map as JsonMap, Value};

#[cfg(unix)]
use gap_server::local_ipc::LocalIpcClient;

use super::{EXIT_CONFIG_ERROR, EXIT_NOT_FOUND, EXIT_RUNTIME_ERROR, EXIT_SECURITY_DENIED};

const DEFAULT_CLIENT_TIMEOUT_MS: u64 = 30_000;
const MAX_CA_CERT_BYTES: usize = 512 * 1024;
const LAN_CLI_IDENTITY_FILENAME: &str = "lan-client-identity.seed";

/// Wire framing mode for CLI transport execution (`OPS-058`, `FED-028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum FramingMode {
    /// Automatic negotiation (JSON/NDJSON on JSON doors, backwards-compatible default).
    #[default]
    Auto,
    /// Legacy JSON / NDJSON / HTTP-1.1 text framing.
    Json,
    /// High-throughput `GAPB` v1 binary Protobuf framing (`unix://` and `lan+pqc://`).
    Binary,
}

/// Common target selection flags shared across `gap exec`, `ls`, `search`, `schema`, and `decide`.
#[derive(Debug, Clone, Args)]
pub struct ExecTargetArgs {
    /// Explicit local Unix socket path (`unix://...`).
    #[arg(long, short = 's')]
    pub socket: Option<PathBuf>,

    /// Explicit target endpoint URI (`unix://...`, `lan+pqc://...`, `https://...`).
    #[arg(long, short = 't')]
    pub target: Option<String>,

    /// Path to `gap.toml` used with `--no-daemon` or default store/auth resolution.
    #[arg(long, short = 'c', default_value = "gap.toml")]
    pub config: PathBuf,

    /// Execute in single-shot serverless mode over `gap.toml` + `SnapshotCache` without a daemon (`OPS-054`).
    #[arg(long)]
    pub no_daemon: bool,

    /// Bearer credential for remote HTTPS targets (also reads `GAP_API_KEY`; redacted on output).
    #[arg(long)]
    pub api_key: Option<String>,

    /// Paired LAN peer identifier when targeting `lan+pqc://` (`FED-024`).
    #[arg(long)]
    pub peer_id: Option<String>,

    /// Explicit path to `lan-trust-store.json` (`FED-024`).
    #[arg(long)]
    pub trust_store: Option<PathBuf>,

    /// PEM CA bundle path for self-signed `https://` targets (`SEC-075`).
    #[arg(long)]
    pub ca_cert: Option<PathBuf>,

    /// Per-request deadline timeout in milliseconds (`INV-12`).
    #[arg(long, default_value_t = DEFAULT_CLIENT_TIMEOUT_MS)]
    pub timeout_ms: u64,

    /// Transport framing mode (`auto`, `json`, or `binary` `GAPB` v1; `OPS-058`, `FED-028`).
    #[arg(long, value_enum, default_value_t = FramingMode::Auto)]
    pub framing: FramingMode,
}

/// Validated execution target resolved from CLI flags and environment defaults (`OPS-052`, `OPS-053`).
#[derive(Debug, Clone)]
pub enum ResolvedTarget {
    /// In-process single-shot execution over `gap.toml` + `SnapshotCache` (`OPS-054`).
    ServerlessNoDaemon {
        /// Path to `gap.toml`.
        config_path: PathBuf,
    },
    /// Auto-connected or explicitly targeted Unix domain socket hub (`FED-020`, `OPS-055`).
    UnixSocket {
        /// Canonical `unix://...` endpoint URI.
        uri: EndpointUri,
        /// Filesystem path to `hub.sock`.
        socket_path: PathBuf,
    },
    /// Paired offline PQC LAN mesh target (`lan+pqc://`, `FED-023`..`FED-027`).
    OfflineLanPqc {
        /// Canonical `lan+pqc://...` endpoint URI.
        uri: EndpointUri,
        /// Optional explicit peer ID selector.
        peer_id: Option<String>,
        /// Optional explicit `lan-trust-store.json` path.
        trust_store_path: Option<PathBuf>,
        /// Optional `gap.toml` path for `lan_allow_cidrs` / state dir resolution.
        config_path: PathBuf,
    },
    /// Validated `https://` endpoint target (`OPS-052`, `SEC-075`).
    Https {
        /// Canonical `https://...` endpoint URI.
        uri: EndpointUri,
        /// Optional PEM CA cert path for pinned local TLS verification.
        ca_cert: Option<PathBuf>,
    },
}

/// Structured target failure preserving `OPS-044` exit code classification and `INV-15` redaction.
#[derive(Debug)]
pub struct CliExecError {
    /// Standardized CLI exit code (`1`, `2`, `3`, or `4`).
    pub exit_code: i32,
    /// Pre-redacted diagnostic message.
    pub message: String,
}

impl CliExecError {
    /// Builds a CLI config / validation error (`exit_code = 2`).
    #[must_use]
    pub fn config(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_CONFIG_ERROR,
            message: msg.into(),
        }
    }

    /// Builds a CLI runtime / I/O execution error (`exit_code = 1`).
    #[must_use]
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_RUNTIME_ERROR,
            message: msg.into(),
        }
    }

    /// Builds a CLI security / authorization / pairing rejection (`exit_code = 3`).
    #[must_use]
    pub fn security(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_SECURITY_DENIED,
            message: msg.into(),
        }
    }

    /// Builds a CLI missing-resource error (`exit_code = 4`).
    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_NOT_FOUND,
            message: msg.into(),
        }
    }
}

/// Resolves `~/.gap` (or `$GAP_HOME`) safely, falling back to `USERPROFILE` on Windows.
#[must_use]
pub fn resolve_gap_home_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("GAP_HOME") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".gap");
        }
    }
    if let Ok(userprofile) = std::env::var("USERPROFILE") {
        let trimmed = userprofile.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".gap");
        }
    }
    PathBuf::from(".gap")
}

/// Resolves default auto-connect UDS path (`$GAP_HUB_SOCKET` or `~/.gap/run/hub.sock`, `OPS-053`).
#[must_use]
pub fn resolve_default_hub_socket_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("GAP_HUB_SOCKET") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed.strip_prefix("unix://").unwrap_or(trimmed));
        }
    }
    resolve_gap_home_dir().join("run").join("hub.sock")
}

/// Resolves `state_dir` from `--config <gap.toml>` when present, otherwise `<gap_home>/state`.
#[must_use]
pub fn resolve_cli_state_dir(config_path: &Path) -> PathBuf {
    if config_path.exists()
        && let Ok(sf) = ServerFile::load(config_path)
    {
        return gap_server::runtime_m8::resolve_state_dir(&sf);
    }
    resolve_gap_home_dir().join("state")
}

/// Resolves `lan-trust-store.json` from explicit override, `gap.toml` `state_dir`, or `~/.gap`.
#[must_use]
pub fn resolve_trust_store_path(explicit: Option<&Path>, config_path: &Path) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if config_path.exists()
        && let Ok(sf) = ServerFile::load(config_path)
    {
        return gap_server::runtime_m8::resolve_state_dir(&sf).join("lan-trust-store.json");
    }
    resolve_gap_home_dir().join("lan-trust-store.json")
}

/// Builds a [`Redactor`] pre-loaded with any caller-provided API credentials (`INV-15`).
#[must_use]
pub fn build_cli_redactor(api_key: Option<&str>) -> Arc<Redactor> {
    let redactor = Arc::new(Redactor::new());
    if let Some(raw) = api_key
        && !raw.trim().is_empty()
    {
        redactor.register_secret(&VaultSecretString::from_slice(raw.trim()));
    }
    if let Ok(env_key) = std::env::var("GAP_API_KEY")
        && !env_key.trim().is_empty()
    {
        redactor.register_secret(&VaultSecretString::from_slice(env_key.trim()));
    }
    redactor
}

/// Resolves the optional Bearer credential from `--api-key` or `GAP_API_KEY`.
#[must_use]
pub fn resolve_api_key(args: &ExecTargetArgs) -> Option<String> {
    args.api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("GAP_API_KEY")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
}

/// Recursively scrubs secret strings across any JSON value (`INV-15`).
pub fn redact_json_value(redactor: &Redactor, value: &mut Value) {
    match value {
        Value::String(s) => {
            *s = redactor.redact_text(s);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(redactor, item);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                redact_json_value(redactor, val);
            }
        }
        _ => {}
    }
}

/// Resolves and strictly validates target URI flags before opening any connection (`OPS-052`, `OPS-053`).
///
/// # Errors
///
/// Returns [`CliExecError`] with exit code `2` on conflicting flags, malformed `EndpointUri`, or
/// disallowed transport schemes (`http://`, `ftp://`, `..` traversal, etc.).
pub fn resolve_target(args: &ExecTargetArgs) -> Result<ResolvedTarget, CliExecError> {
    if args.no_daemon && (args.socket.is_some() || args.target.is_some()) {
        return Err(CliExecError::config(
            "`--no-daemon` cannot be combined with `--socket` or `--target`",
        ));
    }
    if args.socket.is_some() && args.target.is_some() {
        return Err(CliExecError::config(
            "provide either `--socket` or `--target`, not both",
        ));
    }

    if args.no_daemon {
        return Ok(ResolvedTarget::ServerlessNoDaemon {
            config_path: args.config.clone(),
        });
    }

    if let Some(ref raw_sock) = args.socket {
        let abs = make_absolute_socket_path(raw_sock)?;
        let raw_uri = format!("unix://{}", abs.display());
        let uri = EndpointUri::parse(&raw_uri).map_err(|err| {
            CliExecError::config(format!(
                "invalid `--socket` URI `{raw_uri}`: {err} (`OPS-052`)"
            ))
        })?;
        return Ok(ResolvedTarget::UnixSocket {
            uri,
            socket_path: abs,
        });
    }

    if let Some(ref raw_target) = args.target {
        let uri = EndpointUri::parse(raw_target).map_err(|err| {
            CliExecError::config(format!(
                "invalid `--target` endpoint URI `{raw_target}`: {err} (`OPS-052`)"
            ))
        })?;
        return match uri.scheme() {
            EndpointScheme::Unix => {
                let path = PathBuf::from(uri.path().unwrap_or_default());
                Ok(ResolvedTarget::UnixSocket {
                    uri,
                    socket_path: path,
                })
            }
            EndpointScheme::LanPqc => Ok(ResolvedTarget::OfflineLanPqc {
                uri,
                peer_id: args.peer_id.clone(),
                trust_store_path: args.trust_store.clone(),
                config_path: args.config.clone(),
            }),
            EndpointScheme::Https => Ok(ResolvedTarget::Https {
                uri,
                ca_cert: args.ca_cert.clone(),
            }),
            other => Err(CliExecError::config(format!(
                "unsupported CLI `--target` transport scheme `{}` (`OPS-052`, `OPS-053`)",
                other.as_str()
            ))),
        };
    }

    let default_sock = resolve_default_hub_socket_path();
    let abs = make_absolute_socket_path(&default_sock)?;
    let raw_uri = format!("unix://{}", abs.display());
    let uri = EndpointUri::parse(&raw_uri).map_err(|err| {
        CliExecError::config(format!(
            "invalid default hub socket path `{raw_uri}`: {err}"
        ))
    })?;
    Ok(ResolvedTarget::UnixSocket {
        uri,
        socket_path: abs,
    })
}

fn make_absolute_socket_path(raw: &Path) -> Result<PathBuf, CliExecError> {
    let text = raw.to_string_lossy();
    let stripped = text.strip_prefix("unix://").unwrap_or(&text);
    let candidate = Path::new(stripped);
    if candidate.is_absolute() {
        Ok(candidate.to_path_buf())
    } else {
        let cwd = std::env::current_dir()
            .map_err(|err| CliExecError::config(format!("resolve working directory: {err}")))?;
        Ok(cwd.join(candidate))
    }
}

/// Ensures `dir` exists with `0700` permissions (refusing symlinks on Unix, `SEC-040`).
///
/// # Errors
///
/// Returns [`CliExecError`] on symlink collision, permission errors, or I/O failures.
pub fn ensure_private_dir(dir: &Path) -> Result<(), CliExecError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CliExecError::security(format!(
                    "refusing symlink or non-directory at `{}`",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| {
                CliExecError::runtime(format!("create directory `{}`: {e}", dir.display()))
            })?;
        }
        Err(err) => {
            return Err(CliExecError::runtime(format!(
                "inspect directory `{}`: {err}",
                dir.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| CliExecError::runtime(format!("chmod 0700 `{}`: {e}", dir.display())))?;
    }
    Ok(())
}

/// Atomically loads or creates a 32-byte seed-backed [`HybridPeerKeypair`] in `<dir>/<filename>`
/// under strict `0700`/`0600` symlink-safe guarantees (`FED-023`, `INV-15`).
///
/// # Errors
///
/// Returns [`CliExecError`] on symlink collisions, corrupt seed files, or I/O failures.
pub fn load_or_create_lan_identity_in(
    dir: &Path,
    filename: &str,
) -> Result<(HybridPeerKeypair, String), CliExecError> {
    ensure_private_dir(dir)?;
    let path = dir.join(filename);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CliExecError::security(format!(
                    "refusing symlink or non-regular key file `{}`",
                    path.display()
                )));
            }
            let secret = read_secret_file_strict(&path).map_err(|err| match err {
                VaultError::InsecurePermissions { mode, .. } => CliExecError::security(format!(
                    "insecure permissions {mode:04o} on LAN identity `{}`; require 0600 or stricter (SEC-040)",
                    path.display()
                )),
                VaultError::InvalidKey { .. } => CliExecError::security(format!(
                    "refusing symlink or non-regular key file `{}`",
                    path.display()
                )),
                other => CliExecError::runtime(format!(
                    "read LAN identity `{}`: {other}",
                    path.display()
                )),
            })?;
            let decoded = hex_decode(secret.expose_secret().trim()).map_err(|e| {
                CliExecError::runtime(format!(
                    "corrupt LAN identity hex `{}`: {e}",
                    path.display()
                ))
            })?;
            let seed: [u8; 32] = decoded.try_into().map_err(|_| {
                CliExecError::runtime(format!(
                    "LAN identity seed `{}` must be exactly 32 bytes",
                    path.display()
                ))
            })?;
            let keypair = HybridPeerKeypair::from_seed(seed).map_err(|e| {
                CliExecError::runtime(format!("derive hybrid peer keypair: {}", e.message()))
            })?;
            let fp = keypair
                .fingerprint()
                .map_err(|e| CliExecError::runtime(e.message().to_owned()))?;
            let node_id = format!("cli-{}", &fp.to_hex()[..12]);
            Ok((keypair, node_id))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let seed = generate_pairing_nonce().map_err(|e| {
                CliExecError::runtime(format!("generate LAN seed: {}", e.message()))
            })?;
            let keypair = HybridPeerKeypair::from_seed(seed).map_err(|e| {
                CliExecError::runtime(format!("derive hybrid peer keypair: {}", e.message()))
            })?;
            let hex = format!("{}\n", hex_encode(&seed));
            let tmp_path = dir.join(format!(".{filename}.tmp.{}", std::process::id()));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| {
                CliExecError::runtime(format!("create temp key `{}`: {e}", tmp_path.display()))
            })?;
            if let Err(e) = f.write_all(hex.as_bytes()) {
                drop(f);
                let _ = fs::remove_file(&tmp_path);
                return Err(CliExecError::runtime(format!(
                    "write temp key `{}`: {e}",
                    tmp_path.display()
                )));
            }
            if let Err(e) = f.sync_all() {
                drop(f);
                let _ = fs::remove_file(&tmp_path);
                return Err(CliExecError::runtime(format!(
                    "sync temp key `{}`: {e}",
                    tmp_path.display()
                )));
            }
            drop(f);
            if let Err(e) = fs::rename(&tmp_path, &path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CliExecError::runtime(format!(
                    "commit LAN identity `{}`: {e}",
                    path.display()
                )));
            }
            let fp = keypair
                .fingerprint()
                .map_err(|e| CliExecError::runtime(e.message().to_owned()))?;
            let node_id = format!("cli-{}", &fp.to_hex()[..12]);
            Ok((keypair, node_id))
        }
        Err(err) => Err(CliExecError::runtime(format!(
            "inspect LAN identity `{}`: {err}",
            path.display()
        ))),
    }
}

/// Summary metadata emitted alongside `--json` execution results when `--no-daemon` warms
/// [`gap_snapshot::SnapshotCache`].
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    /// Decoded GAP-QL execution payload (`data`, `errors`, `extensions`).
    pub response: GraphqlResponse,
    /// Standardized exit code (`0`, `1`, `3`, or `4`).
    pub exit_code: i32,
    /// Indicates whether `--no-daemon` hit [`gap_snapshot::SnapshotCache`].
    pub snapshot_cache_hit: Option<bool>,
}

/// Classifies a [`GraphqlResponse`] into standardized `OPS-044` exit codes (`0`/`1`/`3`/`4`).
#[must_use]
pub fn classify_graphql_exit_code(resp: &GraphqlResponse) -> i32 {
    if resp.errors.is_empty() {
        return super::EXIT_OK;
    }
    let mut saw_not_found = false;
    for err in &resp.errors {
        match err.extensions.code {
            ErrorCode::Unauthenticated
            | ErrorCode::Forbidden
            | ErrorCode::AuthRequired
            | ErrorCode::ApprovalRequired
            | ErrorCode::TenantMismatch => return EXIT_SECURITY_DENIED,
            ErrorCode::UnknownField | ErrorCode::PersistedOperationNotFound => {
                saw_not_found = true;
            }
            _ => {}
        }
    }
    if saw_not_found && resp.data.is_none() {
        EXIT_NOT_FOUND
    } else {
        EXIT_RUNTIME_ERROR
    }
}

/// Executes a single [`GraphqlRequest`] against `target` using automatic framing (`OPS-052`,
/// `OPS-053`, `INV-15`).
///
/// # Errors
///
/// Returns [`CliExecError`] with standardized `OPS-044` exit code and redacted error text.
pub async fn execute_graphql_target(
    target: &ResolvedTarget,
    request: &GraphqlRequest,
    api_key: Option<&str>,
    timeout_ms: u64,
    redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    execute_graphql_target_with_framing(
        target,
        request,
        api_key,
        timeout_ms,
        FramingMode::Auto,
        redactor,
    )
    .await
}

/// Executes a single [`GraphqlRequest`] against `target` with explicit [`FramingMode`] (`OPS-058`,
/// `FED-028`, `INV-15`).
///
/// # Errors
///
/// Returns [`CliExecError`] with standardized `OPS-044` exit code and redacted error text.
pub async fn execute_graphql_target_with_framing(
    target: &ResolvedTarget,
    request: &GraphqlRequest,
    api_key: Option<&str>,
    timeout_ms: u64,
    framing: FramingMode,
    redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    let out = match target {
        ResolvedTarget::ServerlessNoDaemon { config_path } => {
            if framing == FramingMode::Binary {
                return Err(CliExecError::config(
                    "`--framing binary` is supported only on `unix://` and `lan+pqc://` targets",
                ));
            }
            Box::pin(execute_serverless(
                config_path,
                request,
                timeout_ms,
                redactor,
            ))
            .await?
        }
        ResolvedTarget::UnixSocket { socket_path, .. } => {
            Box::pin(execute_unix_socket(
                socket_path,
                request,
                api_key,
                timeout_ms,
                framing,
                redactor,
            ))
            .await?
        }
        ResolvedTarget::OfflineLanPqc {
            uri,
            peer_id,
            trust_store_path,
            config_path,
        } => {
            Box::pin(execute_offline_lan(
                uri,
                peer_id.as_deref(),
                trust_store_path.as_deref(),
                config_path,
                request,
                framing,
                redactor,
            ))
            .await?
        }
        ResolvedTarget::Https { uri, ca_cert } => {
            if framing == FramingMode::Binary {
                return Err(CliExecError::config(
                    "`--framing binary` is supported only on `unix://` and `lan+pqc://` targets",
                ));
            }
            Box::pin(execute_https(
                uri,
                ca_cert.as_deref(),
                request,
                api_key,
                timeout_ms,
                redactor,
            ))
            .await?
        }
    };
    Ok(out)
}

async fn execute_serverless(
    config_path: &Path,
    request: &GraphqlRequest,
    timeout_ms: u64,
    redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    if !config_path.exists() {
        return Err(CliExecError::not_found(format!(
            "config file not found: `{}`",
            config_path.display()
        )));
    }
    let sf = ServerFile::load(config_path)
        .map_err(|err| CliExecError::config(redactor.redact_text(&err.to_string())))?;
    let sf_redactor = Arc::clone(sf.secret_redactor());
    let gateway = EmbeddedGatewayBuilder::from_server_file(sf)
        .build()
        .await
        .map_err(|err| CliExecError::runtime(sf_redactor.redact_text(&err.to_string())))?;

    let gw_redactor = Arc::clone(&gateway.assembled().app_state.secret_redactor);
    let cache_hit = gateway.snapshot_cache_status().from_cache;
    let cfg = &gateway.assembled().config;
    let tenant = cfg.gateway.default_tenant.clone();

    let mut principal = Principal::new("gap-cli-local", PrincipalKind::Human, tenant.clone());
    let mut scopes = BTreeSet::new();
    scopes.insert("read".to_owned());
    scopes.insert("read:all".to_owned());
    scopes.insert("write".to_owned());
    principal.scopes = scopes;
    principal = principal.with_transport_origin(TransportOrigin::InProcess, None, None);

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let snapshot = gateway.assembled().snapshot_handle.pin();
    let ctx = RequestContext::try_new(
        Uuid::now_v7(),
        tenant,
        principal,
        deadline,
        Budget::new(cfg.limits.max_cost_units),
        TraceCtx::generate_root(true),
        0,
        None,
        snapshot,
    )
    .map_err(|err| CliExecError::security(gw_redactor.redact_text(err.message())))?;

    let mut response = Box::pin(gateway.execute(
        ctx,
        request.query.as_deref().unwrap_or(""),
        Value::Object(request.variables.clone()),
        request.operation_name.as_deref(),
    ))
    .await;
    scrub_graphql_response(redactor, &gw_redactor, &mut response);
    let exit_code = classify_graphql_exit_code(&response);
    Ok(ExecutionOutcome {
        response,
        exit_code,
        snapshot_cache_hit: Some(cache_hit),
    })
}

#[cfg(unix)]
async fn execute_unix_socket(
    socket_path: &Path,
    request: &GraphqlRequest,
    api_key: Option<&str>,
    timeout_ms: u64,
    framing: FramingMode,
    redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    let mut client = LocalIpcClient::connect_unix(socket_path)
        .await
        .map_err(|err| classify_io_err(err, socket_path, redactor))?;

    let timeout = Duration::from_millis(timeout_ms.max(1));
    let mut response = if framing == FramingMode::Binary {
        let mut headers = Vec::new();
        if let Some(token) = api_key {
            headers.push(GapWireHeader {
                key: "authorization".to_owned(),
                value: format!("Bearer {token}"),
            });
        }
        tokio::time::timeout(
            timeout,
            client.execute_binary_with_headers(request, headers, None),
        )
        .await
        .map_err(|_| {
            CliExecError::runtime(format!("UDS binary request timed out after {timeout_ms}ms"))
        })?
        .map_err(|err| classify_io_err(err, socket_path, redactor))?
    } else {
        let mut line_val = serde_json::to_value(request)
            .map_err(|e| CliExecError::config(format!("serialize GraphQL request: {e}")))?;
        if let Some(token) = api_key
            && let Value::Object(ref mut map) = line_val
        {
            map.insert(
                "authorization".to_owned(),
                Value::String(format!("Bearer {token}")),
            );
        }
        let line = serde_json::to_string(&line_val)
            .map_err(|e| CliExecError::config(format!("encode NDJSON line: {e}")))?;

        tokio::time::timeout(timeout, client.execute_raw_json(&line))
            .await
            .map_err(|_| {
                CliExecError::runtime(format!("UDS request timed out after {timeout_ms}ms"))
            })?
            .map_err(|err| classify_io_err(err, socket_path, redactor))?
    };

    scrub_graphql_response(redactor, redactor, &mut response);
    let exit_code = classify_graphql_exit_code(&response);
    Ok(ExecutionOutcome {
        response,
        exit_code,
        snapshot_cache_hit: None,
    })
}

#[cfg(not(unix))]
async fn execute_unix_socket(
    _socket_path: &Path,
    _request: &GraphqlRequest,
    _api_key: Option<&str>,
    _timeout_ms: u64,
    _framing: FramingMode,
    _redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    Err(CliExecError::config(
        "`unix://` local IPC is only supported on Unix platforms (`OPS-052`)",
    ))
}

async fn execute_offline_lan(
    uri: &EndpointUri,
    explicit_peer_id: Option<&str>,
    explicit_trust_store: Option<&Path>,
    config_path: &Path,
    request: &GraphqlRequest,
    framing: FramingMode,
    redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    let trust_path = resolve_trust_store_path(explicit_trust_store, config_path);
    let mut store = LanTrustStore::open(&trust_path).map_err(|err| {
        CliExecError::security(format!(
            "open LAN trust store `{}`: {}",
            trust_path.display(),
            redactor.redact_text(&err.to_string())
        ))
    })?;

    let peer_id = resolve_lan_peer_id(&store, uri, explicit_peer_id)?;
    let endpoint_url = normalize_lan_graphql_url(uri);

    let identity_dir = resolve_gap_home_dir();
    let (identity, node_id) =
        load_or_create_lan_identity_in(&identity_dir, LAN_CLI_IDENTITY_FILENAME)?;

    let mut lan_cfg = if config_path.exists() {
        ServerFile::load(config_path)
            .map(|sf| sf.config().transport_modes.offline_lan.clone())
            .unwrap_or_default()
    } else {
        OfflineLanModeConfig::default()
    };
    lan_cfg.enabled = true;
    if lan_cfg.lan_allow_cidrs.is_empty() && store.active_paired_ips().is_empty() {
        lan_cfg.lan_allow_cidrs = vec![
            "127.0.0.0/8".to_owned(),
            "::1/128".to_owned(),
            "10.0.0.0/8".to_owned(),
            "172.16.0.0/12".to_owned(),
            "192.168.0.0/16".to_owned(),
        ];
    }

    let mut pqc_cfg = LanPqcConfig::new(node_id, Arc::new(identity))
        .map_err(|err| CliExecError::runtime(redactor.redact_text(&err.to_string())))?;
    pqc_cfg.pqc_mode = lan_cfg.pqc_tls_mode;

    let client = LanPqcClient::from_config_and_store(pqc_cfg, &lan_cfg, &store)
        .map_err(|err| CliExecError::security(redactor.redact_text(&err.to_string())))?;

    let (status, resp_body) = if framing == FramingMode::Binary {
        let variables_json = if request.variables.is_empty() {
            Bytes::new()
        } else {
            Bytes::from(
                serde_json::to_vec(&request.variables)
                    .map_err(|e| CliExecError::config(format!("encode GraphQL variables: {e}")))?,
            )
        };
        let extensions_json = if request.extensions.is_empty() {
            Bytes::new()
        } else {
            Bytes::from(
                serde_json::to_vec(&request.extensions)
                    .map_err(|e| CliExecError::config(format!("encode GraphQL extensions: {e}")))?,
            )
        };
        let wire_req = GapWireRequest {
            stream_id: 1,
            query: request.query.clone().unwrap_or_default(),
            operation_name: request.operation_name.clone().unwrap_or_default(),
            variables_json,
            extensions_json,
            idempotency_key: String::new(),
            headers: Vec::new(),
            media_type: "application/graphql-response+json".to_owned(),
        };
        let send_res = client
            .send_binary_pipelined(
                &mut store,
                &peer_id,
                &endpoint_url,
                vec![wire_req],
                DEFAULT_MAX_FRAME_BYTES,
            )
            .await;
        if let Err(save_err) = store.save() {
            tracing::warn!(error = %save_err, "failed saving updated LAN trust store");
        }
        let (_verified_peer, mut resps) = send_res.map_err(|err| map_lan_pqc_err(err, redactor))?;
        let wire_resp = resps.pop().ok_or_else(|| {
            CliExecError::runtime("LAN peer returned empty GAPB binary response list")
        })?;
        let code = u16::try_from(wire_resp.status_code).unwrap_or(500);
        (code, wire_resp.body_json.to_vec())
    } else {
        let body = serde_json::to_vec(request)
            .map_err(|e| CliExecError::config(format!("encode GraphQL payload: {e}")))?;
        let mut lan_req = LanPeerRequest::post(peer_id, endpoint_url, body);
        lan_req
            .headers
            .push(("content-type".to_owned(), "application/json".to_owned()));
        lan_req.headers.push((
            "accept".to_owned(),
            "application/graphql-response+json, application/json".to_owned(),
        ));

        let send_res = client.send(&mut store, &lan_req).await;
        if let Err(save_err) = store.save() {
            tracing::warn!(error = %save_err, "failed saving updated LAN trust store");
        }
        let (_verified_peer, resp) = send_res.map_err(|err| map_lan_pqc_err(err, redactor))?;
        (resp.status, resp.body)
    };

    let mut response = decode_graphql_http_body(status, &resp_body, redactor)?;
    scrub_graphql_response(redactor, redactor, &mut response);
    let exit_code = classify_graphql_exit_code(&response);
    Ok(ExecutionOutcome {
        response,
        exit_code,
        snapshot_cache_hit: None,
    })
}

fn map_lan_pqc_err(
    err: gap_server::net_lan_peer::LanPqcError,
    redactor: &Redactor,
) -> CliExecError {
    let msg = redactor.redact_text(&err.to_string());
    match err {
        gap_server::net_lan_peer::LanPqcError::FingerprintDrift { .. }
        | gap_server::net_lan_peer::LanPqcError::Pairing(_)
        | gap_server::net_lan_peer::LanPqcError::PolicyViolation(_)
        | gap_server::net_lan_peer::LanPqcError::EgressDenied(_)
        | gap_server::net_lan_peer::LanPqcError::TlsHandshake(_)
        | gap_server::net_lan_peer::LanPqcError::IdentityAttestation(_) => {
            CliExecError::security(msg)
        }
        _ => CliExecError::runtime(msg),
    }
}

async fn execute_https(
    uri: &EndpointUri,
    ca_cert_path: Option<&Path>,
    request: &GraphqlRequest,
    api_key: Option<&str>,
    timeout_ms: u64,
    redactor: &Arc<Redactor>,
) -> Result<ExecutionOutcome, CliExecError> {
    let url = normalize_https_graphql_url(uri);
    let mut allow_cidrs: Vec<&str> = Vec::new();
    if let Some(host) = uri.host()
        && (host == "127.0.0.1" || host == "localhost" || host == "::1")
    {
        allow_cidrs.push("127.0.0.0/8");
        allow_cidrs.push("::1/128");
    }
    let policy = EgressPolicy::for_branch(&url, false, allow_cidrs).map_err(|err| {
        CliExecError::config(format!(
            "egress policy error for `{}`: {}",
            uri.as_str(),
            redactor.redact_text(&err.to_string())
        ))
    })?;

    let mut client = HttpClient::new(policy).with_timeout(Duration::from_millis(timeout_ms.max(1)));
    if let Some(ca_path) = ca_cert_path {
        let ca_bytes = read_bounded_regular_file(ca_path, MAX_CA_CERT_BYTES)?;
        let tls =
            TlsClientConfig::from_pem_with_pqc(&ca_bytes, None, None, PqcTlsMode::HybridPreferred)
                .map_err(|err| CliExecError::security(redactor.redact_text(&err.to_string())))?;
        client = client.with_tls(tls);
    }

    let body = serde_json::to_vec(request)
        .map_err(|e| CliExecError::config(format!("encode GraphQL payload: {e}")))?;
    let mut http_req = HttpRequest::post(url, body)
        .with_header_str("content-type", "application/json")
        .map_err(|e| CliExecError::config(e.to_string()))?
        .with_header_str(
            "accept",
            "application/graphql-response+json, application/json",
        )
        .map_err(|e| CliExecError::config(e.to_string()))?
        .with_timeout(Duration::from_millis(timeout_ms.max(1)));

    if let Some(token) = api_key {
        http_req = http_req
            .with_bearer_token(token)
            .map_err(|e| CliExecError::config(redactor.redact_text(&e.to_string())))?;
    }

    let resp = client.send(http_req).await.map_err(|err| {
        let msg = redactor.redact_text(&err.to_string());
        if msg.contains("TLS") || msg.contains("SPIFFE") || msg.contains("egress") {
            CliExecError::security(msg)
        } else {
            CliExecError::runtime(msg)
        }
    })?;

    let mut response = decode_graphql_http_body(resp.status.as_u16(), &resp.body, redactor)?;
    scrub_graphql_response(redactor, redactor, &mut response);
    let mut exit_code = classify_graphql_exit_code(&response);
    if exit_code == super::EXIT_OK && matches!(resp.status.as_u16(), 401 | 403) {
        exit_code = EXIT_SECURITY_DENIED;
    } else if exit_code == super::EXIT_OK && resp.status.as_u16() >= 400 {
        exit_code = EXIT_RUNTIME_ERROR;
    }
    Ok(ExecutionOutcome {
        response,
        exit_code,
        snapshot_cache_hit: None,
    })
}

fn decode_graphql_http_body(
    status: u16,
    body: &[u8],
    redactor: &Redactor,
) -> Result<GraphqlResponse, CliExecError> {
    if let Ok(parsed) = serde_json::from_slice::<GraphqlResponse>(body) {
        return Ok(parsed);
    }
    let text = String::from_utf8_lossy(body);
    let scrubbed = redactor.redact_text(&text);
    if status == 401 || status == 403 {
        return Err(CliExecError::security(format!("HTTP {status}: {scrubbed}")));
    }
    if status == 404 {
        return Err(CliExecError::not_found(format!(
            "HTTP {status}: {scrubbed}"
        )));
    }
    Err(CliExecError::runtime(format!(
        "unexpected non-GraphQL HTTP {status} response: {scrubbed}"
    )))
}

fn scrub_graphql_response(primary: &Redactor, secondary: &Redactor, resp: &mut GraphqlResponse) {
    if let Some(ref mut data) = resp.data {
        redact_json_value(primary, data);
        redact_json_value(secondary, data);
    }
    for err in &mut resp.errors {
        let scrubbed = secondary.redact_text(&primary.redact_text(err.message()));
        *err = GapError::new(err.code(), scrubbed);
    }
    let mut ext_val = Value::Object(std::mem::take(&mut resp.extensions));
    redact_json_value(primary, &mut ext_val);
    redact_json_value(secondary, &mut ext_val);
    if let Value::Object(map) = ext_val {
        resp.extensions = map;
    } else {
        resp.extensions = JsonMap::new();
    }
}

fn resolve_lan_peer_id(
    store: &LanTrustStore,
    uri: &EndpointUri,
    explicit_peer_id: Option<&str>,
) -> Result<String, CliExecError> {
    if let Some(pid) = explicit_peer_id {
        let trimmed = pid.trim();
        let rec = store.get(trimmed).ok_or_else(|| {
            CliExecError::not_found(format!(
                "paired LAN peer `{trimmed}` not found in trust store; run `gap hub pair`"
            ))
        })?;
        return Ok(rec.peer_id.clone());
    }
    let target_host = uri.host().unwrap_or("");
    let target_port = uri.port();
    let matches: Vec<String> = store
        .list()
        .into_iter()
        .filter(|rec| {
            rec.endpoint.scheme() == EndpointScheme::LanPqc
                && rec.endpoint.host() == Some(target_host)
                && (target_port.is_none() || rec.endpoint.port() == target_port)
        })
        .map(|rec| rec.peer_id.clone())
        .collect();
    match matches.len() {
        1 => Ok(matches[0].clone()),
        0 => Err(CliExecError::not_found(format!(
            "no paired LAN peer matches `{}`; run `gap hub pair` or pass `--peer-id`",
            uri.as_str()
        ))),
        n => Err(CliExecError::config(format!(
            "{n} paired LAN peers match `{}`; disambiguate with `--peer-id`",
            uri.as_str()
        ))),
    }
}

fn normalize_lan_graphql_url(uri: &EndpointUri) -> String {
    match uri.path() {
        Some(p) if !p.is_empty() && p != "/" => uri.as_str().to_owned(),
        _ => format!("{}/graphql", uri.as_str().trim_end_matches('/')),
    }
}

fn normalize_https_graphql_url(uri: &EndpointUri) -> String {
    match uri.path() {
        Some(p) if !p.is_empty() && p != "/" => uri.as_str().to_owned(),
        _ => format!("{}/graphql", uri.as_str().trim_end_matches('/')),
    }
}

#[cfg(unix)]
fn classify_io_err(err: std::io::Error, path: &Path, redactor: &Redactor) -> CliExecError {
    let scrubbed = redactor.redact_text(&err.to_string());
    match err.kind() {
        std::io::ErrorKind::NotFound => CliExecError::not_found(format!(
            "local hub socket not found at `{}` ({scrubbed}); start with `gap hub start` or pass `--no-daemon`",
            path.display()
        )),
        std::io::ErrorKind::PermissionDenied => CliExecError::security(format!(
            "local IPC permission denied for `{}`: {scrubbed}",
            path.display()
        )),
        _ => CliExecError::runtime(format!(
            "local IPC error for `{}`: {scrubbed}",
            path.display()
        )),
    }
}

/// Reads a bounded regular file refusing symlinks (`SEC-040`).
///
/// # Errors
///
/// Returns [`CliExecError`] on missing file (`4`), symlink/permission issue (`3`), or oversize/I/O error (`1`).
pub fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, CliExecError> {
    let meta = fs::symlink_metadata(path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => {
            CliExecError::not_found(format!("file not found: `{}`", path.display()))
        }
        std::io::ErrorKind::PermissionDenied => {
            CliExecError::security(format!("permission denied reading `{}`", path.display()))
        }
        _ => CliExecError::runtime(format!("stat `{}`: {err}", path.display())),
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CliExecError::security(format!(
            "refusing symlink or non-regular file `{}`",
            path.display()
        )));
    }
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len > max_bytes {
        return Err(CliExecError::config(format!(
            "file `{}` ({len} bytes) exceeds {max_bytes}-byte limit",
            path.display()
        )));
    }
    fs::read(path).map_err(|err| CliExecError::runtime(format!("read `{}`: {err}", path.display())))
}

/// Computes a deterministic SHA-256/BLAKE3 redacted preview tag for peer keys/fingerprints (`INV-15`).
#[must_use]
pub fn format_fingerprint_preview(fp_hex: &str) -> String {
    if fp_hex.len() <= 16 {
        return fp_hex.to_owned();
    }
    format!("{}..{}", &fp_hex[..8], &fp_hex[fp_hex.len() - 8..])
}

/// Maps a [`TrustTier`] to canonical uppercase label (`"T0"`, `"T1"`, `"T2"`).
#[must_use]
pub const fn trust_tier_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

/// Maps `SystemClock::now_timestamp()` safely for pairing commands.
#[must_use]
pub fn now_timestamp() -> gap_core::clock::Timestamp {
    SystemClock.now_timestamp()
}

/// Formats `PairingError` with sanitized `INV-15` wording.
#[must_use]
pub fn format_pairing_error(err: &PairingError, redactor: &Redactor) -> CliExecError {
    let msg = redactor.redact_text(&err.to_string());
    match err {
        PairingError::UnknownPeer(_) => CliExecError::not_found(msg),
        PairingError::Validation(_) => CliExecError::config(msg),
        PairingError::SasMismatch
        | PairingError::PeerQuarantined { .. }
        | PairingError::PeerDisabled(_)
        | PairingError::FingerprintDrift { .. }
        | PairingError::AlreadyPairedDifferentKey { .. }
        | PairingError::T0ManifestRequired(_)
        | PairingError::Crypto(_) => CliExecError::security(msg),
        _ => CliExecError::runtime(msg),
    }
}

/// Unused helper guard keeping `Profile` and `blake3_hash` available for CLI key tags.
#[must_use]
pub fn key_digest_tag(raw: &[u8]) -> String {
    let digest = blake3_hash(raw);
    hex_encode(&digest[..8])
}

#[allow(dead_code)]
const fn _keep_profile_import() -> Profile {
    Profile::Dev
}
