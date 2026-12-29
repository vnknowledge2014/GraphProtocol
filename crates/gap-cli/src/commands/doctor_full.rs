//! Full M7 `gap doctor` diagnostics (`OPS-044`, `SEC-072`, `SEC-062`, `SEC-040`, `SEC-102`).
//!
//! Runs baseline configuration checks from [`crate::doctor::run_doctor`] together with live
//! OS sandbox probing, egress guard self-tests, exec allow-list binary SHA-256 verification,
//! `SecretRef` / `0600` file vault posture checks, model artifact SHA-256 verification, and
//! Cedar policy compilation checks.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use gap_core::config::{
    A2aRuntimeProfile, DocsBranchKind, EnricherProviderKind, GapConfig, McpTransportKind,
    PeerTransportKind, Profile, RetrievalMode, RouterProviderConfig, SecretRef,
};
use gap_core::filters::SplitBlockBloomFilter;
use gap_core::hw_profile::{HardwareProfile, SimdTier, VectorQuantMode};
use gap_core::ring::wait::WaitStrategy;
use gap_core::runtime_profile::RuntimeTopology;
use gap_core::secret::SecretString;
use gap_core::snapshot::TrustTier;
use gap_core::transport_mode::{EndpointScheme, EndpointUri};
use gap_ingest::enrich::endpoint_is_statically_cloud;
use gap_models::{ModelManager, ModelManifest};
use gap_sec::authz::CompiledPolicySet;
use gap_sec::egress::{
    BlockedIpReason, EgressGuard, Scheme, classify_blocked_ip, parse_target_url,
};
use gap_sec::manifest::ExecAllowList;
use gap_sec::sandbox::{SandboxBackendKind, doctor_check as sandbox_doctor_check};
use gap_sec::vault::{VaultError, read_secret_file_strict};
use gap_server::ServerFile;
use gap_server::enrich_wiring::{
    parse_local_cidrs, parse_pqc_tls_mode, resolve_system_ca_bundle_pem,
    validate_enricher_tls_pem_mode,
};
use gap_server::{EXIT_CONFIG_ERROR, EXIT_OK};
use serde_json::{Value, json};

/// Severity status of one `gap doctor` check entry (`OPS-044`, `SEC-072`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorStatus {
    /// Check passed cleanly.
    Ok,
    /// Non-fatal operational or offline baseline warning.
    Warn,
    /// Blocking configuration, security, or integrity failure.
    Fail,
    /// Optional subsystem not configured at this path.
    Skip,
}

impl DoctorStatus {
    /// Human-readable bracketed tag used in plain text output.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Ok => "[ok]",
            Self::Warn => "[warn]",
            Self::Fail => "[fail]",
            Self::Skip => "[skip]",
        }
    }

    /// Lowercase JSON status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }
}

/// Single diagnostic finding in [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheckEntry {
    /// Stable check identifier (e.g. `security.sandbox`, `branches.exec_allowlist`).
    pub id: String,
    /// Check outcome status.
    pub status: DoctorStatus,
    /// Human-readable summary message (never contains secret material).
    pub message: String,
    /// Optional remediation hint when status is `Warn` or `Fail`.
    pub fix: Option<String>,
}

impl DoctorCheckEntry {
    /// Serializes this entry into a JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("id".to_owned(), Value::String(self.id.clone()));
        obj.insert(
            "status".to_owned(),
            Value::String(self.status.as_str().to_owned()),
        );
        obj.insert("message".to_owned(), Value::String(self.message.clone()));
        if let Some(ref fix) = self.fix {
            obj.insert("fix".to_owned(), Value::String(fix.clone()));
        }
        Value::Object(obj)
    }
}

/// Complete structured report produced by `gap doctor` (`OPS-044`, `SEC-072`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Path of the inspected `gap.toml` configuration file.
    pub config_path: String,
    /// Count of passing checks.
    pub ok_count: usize,
    /// Count of warning checks.
    pub warn_count: usize,
    /// Count of failing checks.
    pub fail_count: usize,
    /// Count of skipped checks.
    pub skip_count: usize,
    /// Ordered list of diagnostic check entries.
    pub checks: Vec<DoctorCheckEntry>,
}

impl DoctorReport {
    /// Converts the full doctor report into a structured JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let checks_json: Vec<Value> = self
            .checks
            .iter()
            .map(DoctorCheckEntry::to_json_value)
            .collect();
        json!({
            "config_path": self.config_path,
            "ok_count": self.ok_count,
            "warn_count": self.warn_count,
            "fail_count": self.fail_count,
            "skip_count": self.skip_count,
            "checks": checks_json,
        })
    }

    fn new(config_path: &Path) -> Self {
        Self {
            config_path: config_path.display().to_string(),
            ok_count: 0,
            warn_count: 0,
            fail_count: 0,
            skip_count: 0,
            checks: Vec::new(),
        }
    }

    fn push(&mut self, entry: DoctorCheckEntry) {
        match entry.status {
            DoctorStatus::Ok => self.ok_count += 1,
            DoctorStatus::Warn => self.warn_count += 1,
            DoctorStatus::Fail => self.fail_count += 1,
            DoctorStatus::Skip => self.skip_count += 1,
        }
        self.checks.push(entry);
    }

    /// Exit code implied by this report (`0` when `fail_count == 0`, otherwise `EXIT_CONFIG_ERROR`).
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        if self.fail_count == 0 {
            EXIT_OK
        } else {
            EXIT_CONFIG_ERROR
        }
    }

    /// Renders human-readable diagnostic lines and summary totals into `out`.
    pub fn write_text(&self, out: &mut dyn Write) {
        for c in &self.checks {
            match &c.fix {
                Some(fix) => {
                    let _ = writeln!(
                        out,
                        "{} {}: {} (fix: {fix})",
                        c.status.tag(),
                        c.id,
                        c.message
                    );
                }
                None => {
                    let _ = writeln!(out, "{} {}: {}", c.status.tag(), c.id, c.message);
                }
            }
        }
        let _ = writeln!(
            out,
            "summary: {} ok, {} warn, {} fail, {} skip",
            self.ok_count, self.warn_count, self.fail_count, self.skip_count
        );
    }
}

/// Input options for [`evaluate_doctor_full`].
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    /// Path to `gap.toml`.
    pub config_path: PathBuf,
    /// Optional override path to `models/manifest.toml`.
    pub models_manifest: Option<PathBuf>,
    /// Optional model cache directory used for `SEC-102` verification.
    pub models_cache: Option<PathBuf>,
    /// Emit structured JSON instead of human-readable text.
    pub json: bool,
}

impl DoctorOptions {
    /// Builds default [`DoctorOptions`] targeting `config_path`.
    #[must_use]
    pub fn new(config_path: impl Into<PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            models_manifest: None,
            models_cache: None,
            json: false,
        }
    }
}

/// Evaluates all configuration, sandbox, egress, allow-list, vault, model, and policy checks
/// (`OPS-044`, `SEC-072`, `SEC-062`, `SEC-040`, `SEC-102`, `SEC-020`).
#[must_use]
pub fn evaluate_doctor_full(opts: &DoctorOptions) -> DoctorReport {
    let mut report = DoctorReport::new(&opts.config_path);

    // 1. Run baseline M1 config & filesystem checks, replacing M1 placeholder "skipped" lines
    // with the real M7 checks below.
    let mut legacy_stdout = Vec::new();
    let mut legacy_stderr = Vec::new();
    let legacy_exit =
        crate::doctor::run_doctor(&opts.config_path, &mut legacy_stdout, &mut legacy_stderr);
    let legacy_text = String::from_utf8_lossy(&legacy_stdout);
    for entry in parse_legacy_lines(&legacy_text) {
        report.push(entry);
    }
    let err_text = String::from_utf8_lossy(&legacy_stderr);
    if legacy_exit != 0 && report.fail_count == 0 && !err_text.trim().is_empty() {
        report.push(DoctorCheckEntry {
            id: "config.parse".to_owned(),
            status: DoctorStatus::Fail,
            message: err_text.trim().to_owned(),
            fix: Some("fix TOML syntax or invalid fields in gap.toml".to_owned()),
        });
    }

    let loaded_cfg = GapConfig::load_from_path_with_process_env(&opts.config_path).ok();

    // 2. SEC-072: Live OS sandbox probe (`sandbox-exec` / `bwrap`).
    check_sandbox(&mut report, loaded_cfg.as_ref());

    // 3. SEC-072: Built-in EgressGuard SSRF matrix self-test.
    check_egress_guard(&mut report);

    // 4. SEC-062 / FED-020 / FED-021: ExecAllowList verification for stdio MCP & peer entries
    // and symlink/file-type inspection for local Unix peer sockets.
    if let Some(cfg) = loaded_cfg.as_ref() {
        check_exec_allowlist(&mut report, cfg);
        check_local_peer_sockets(&mut report, cfg);
        check_s1_router(&mut report, &opts.config_path, cfg);
        check_ingest_enricher(&mut report, &opts.config_path, cfg);
        check_embeddings_provider(&mut report, &opts.config_path, cfg);
        check_vault_posture(&mut report, cfg);
        check_transport_tls_and_db_posture(&mut report, &opts.config_path, cfg);
        check_policy_dir(&mut report, &opts.config_path, cfg);
        check_runtime_and_fast_path(&mut report, cfg);
        check_adaptive_engine(&mut report, cfg);
        check_m22_branches_and_a2a(&mut report, &opts.config_path, cfg);
    }

    // 5. SEC-102: Model manifest & local cache artifact hash verification.
    check_models(&mut report, opts);

    report
}

/// Runs `evaluate_doctor_full` and writes either JSON or human-readable output, returning `0` on
/// success (`fail_count == 0`) or `EXIT_CONFIG_ERROR` (`2`) on failures.
pub fn run_doctor_full(
    opts: &DoctorOptions,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let report = evaluate_doctor_full(opts);
    if opts.json {
        match serde_json::to_string_pretty(&report.to_json_value()) {
            Ok(text) => {
                let _ = writeln!(stdout, "{text}");
            }
            Err(err) => {
                let _ = writeln!(stderr, "error: failed to serialize doctor report: {err}");
                return EXIT_CONFIG_ERROR;
            }
        }
    } else {
        report.write_text(stdout);
    }
    report.exit_code()
}

fn parse_legacy_lines(text: &str) -> Vec<DoctorCheckEntry> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("summary:")
            || line.contains("skipped (not available in M1)")
        {
            continue;
        }
        let (status, rest) = if let Some(r) = line.strip_prefix("[ok]") {
            (DoctorStatus::Ok, r.trim())
        } else if let Some(r) = line.strip_prefix("[warn]") {
            (DoctorStatus::Warn, r.trim())
        } else if let Some(r) = line.strip_prefix("[fail]") {
            (DoctorStatus::Fail, r.trim())
        } else if let Some(r) = line.strip_prefix("[skip]") {
            (DoctorStatus::Skip, r.trim())
        } else {
            continue;
        };

        let (id, body) = match rest.split_once(':') {
            Some((id, msg)) => (id.trim().to_owned(), msg.trim().to_owned()),
            None => ("legacy".to_owned(), rest.to_owned()),
        };
        if id == "embeddings.provider" {
            continue;
        }

        let (message, fix) = match body.split_once("(fix:") {
            Some((msg, fix_tail)) => (
                msg.trim().to_owned(),
                Some(fix_tail.trim_end_matches(')').trim().to_owned()),
            ),
            None => (body, None),
        };

        out.push(DoctorCheckEntry {
            id,
            status,
            message,
            fix,
        });
    }
    out
}

fn check_sandbox(report: &mut DoctorReport, cfg: Option<&GapConfig>) {
    let probe = sandbox_doctor_check();
    let backend_label = match &probe.backend {
        SandboxBackendKind::MacOsSeatbelt => "macos-seatbelt",
        SandboxBackendKind::LinuxBwrap => "linux-bwrap",
        SandboxBackendKind::Unavailable { .. } => "unavailable",
    };

    if probe.functional_probe_ok {
        report.push(DoctorCheckEntry {
            id: "security.sandbox".to_owned(),
            status: DoctorStatus::Ok,
            message: format!(
                "OS sandbox `{backend_label}` operational ({})",
                probe.detail
            ),
            fix: None,
        });
        return;
    }

    let is_prod = cfg.is_some_and(|c| c.profile == Profile::Prod);
    let has_stdio_t2 = cfg.is_some_and(|c| {
        c.branches.iter().any(|b| {
            b.trust_tier() == gap_core::snapshot::TrustTier::T2
                && b.mcp
                    .as_ref()
                    .is_some_and(|m| m.transport == McpTransportKind::Stdio)
        })
    });
    let status = if (is_prod || has_stdio_t2) && !probe.functional_probe_ok {
        DoctorStatus::Fail
    } else {
        DoctorStatus::Warn
    };

    report.push(DoctorCheckEntry {
        id: "security.sandbox".to_owned(),
        status,
        message: format!("OS sandbox `{backend_label}` probe unavailable ({})", probe.detail),
        fix: Some(
            "ensure `/usr/bin/sandbox-exec` (macOS) or `bwrap` (Linux) works cleanly without nesting blocks"
                .to_owned(),
        ),
    });
}

fn check_egress_guard(report: &mut DoctorReport) {
    match EgressGuard::self_test() {
        Ok(()) => report.push(DoctorCheckEntry {
            id: "security.egress_guard".to_owned(),
            status: DoctorStatus::Ok,
            message: "egress SSRF, scheme, redirect, and DNS-rebinding self-test matrix passed"
                .to_owned(),
            fix: None,
        }),
        Err(err) => report.push(DoctorCheckEntry {
            id: "security.egress_guard".to_owned(),
            status: DoctorStatus::Fail,
            message: format!("egress guard self-test failed: {err}"),
            fix: Some("inspect gap-sec egress IP/DNS blocking implementation".to_owned()),
        }),
    }
}

fn verify_stdio_allowlist_entry(
    report: &mut DoctorReport,
    allowlist: &mut ExecAllowList,
    check_id: String,
    kind_label: &str,
    cmd: &str,
    expected_sha: Option<&str>,
    fix_missing: &str,
) {
    let Some(expected_sha) = expected_sha else {
        report.push(DoctorCheckEntry {
            id: check_id,
            status: DoctorStatus::Fail,
            message: format!("{kind_label} `{cmd}` missing pinned `sha256` (SEC-062)"),
            fix: Some(fix_missing.to_owned()),
        });
        return;
    };
    let bin_path = Path::new(cmd);
    match allowlist
        .register(bin_path, Some(expected_sha))
        .and_then(|_| allowlist.verify_before_launch(bin_path))
    {
        Ok(verified) => report.push(DoctorCheckEntry {
            id: check_id,
            status: DoctorStatus::Ok,
            message: format!(
                "verified `{}` sha256={}...",
                verified.canonical_path.display(),
                &verified.sha256_hex[..12.min(verified.sha256_hex.len())]
            ),
            fix: None,
        }),
        Err(err) => report.push(DoctorCheckEntry {
            id: check_id,
            status: DoctorStatus::Fail,
            message: format!("allow-list verification failed for `{cmd}`: {err}"),
            fix: Some("set absolute executable path and matching 64-char sha256".to_owned()),
        }),
    }
}

fn verify_stdio_peer_allowlist(
    report: &mut DoctorReport,
    allowlist: &mut ExecAllowList,
    check_id: String,
    endpoint: &str,
    sha256: Option<&str>,
    fix_missing: &str,
) {
    let parsed = match EndpointUri::parse(endpoint) {
        Ok(uri)
            if matches!(uri.scheme(), EndpointScheme::Stdio | EndpointScheme::Exec)
                && uri.host().is_none() =>
        {
            uri
        }
        Ok(_) => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Fail,
                message:
                    "stdio peer endpoint must use absolute stdio:///abs/path or exec:///abs/path (FED-021)"
                        .to_owned(),
                fix: Some("set endpoint to stdio:///abs/path or exec:///abs/path".to_owned()),
            });
            return;
        }
        Err(err) => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Fail,
                message: format!("invalid stdio peer endpoint: {err} (FED-021)"),
                fix: Some("set endpoint to stdio:///abs/path or exec:///abs/path".to_owned()),
            });
            return;
        }
    };
    let Some(abs_path) = parsed.path().filter(|p| p.starts_with('/')) else {
        report.push(DoctorCheckEntry {
            id: check_id,
            status: DoctorStatus::Fail,
            message: "stdio peer endpoint missing absolute executable path (FED-021)".to_owned(),
            fix: Some("set endpoint to stdio:///abs/path or exec:///abs/path".to_owned()),
        });
        return;
    };
    verify_stdio_allowlist_entry(
        report,
        allowlist,
        check_id,
        "stdio peer binary",
        abs_path,
        sha256,
        fix_missing,
    );
}

fn check_exec_allowlist(report: &mut DoctorReport, cfg: &GapConfig) {
    let mut allowlist = ExecAllowList::new();
    let mut stdio_count = 0usize;

    for branch in &cfg.branches {
        if let Some(mcp) = &branch.mcp
            && mcp.transport == McpTransportKind::Stdio
        {
            stdio_count += 1;
            let cmd = mcp.command.as_deref().unwrap_or_default();
            verify_stdio_allowlist_entry(
                report,
                &mut allowlist,
                format!("branches.{}.exec_allowlist", branch.id),
                "stdio binary",
                cmd,
                mcp.sha256.as_deref(),
                "pin lowercase 64-char sha256 digest in [[branches]] config",
            );
        }

        if let Some(peer) = &branch.peer
            && peer.transport == PeerTransportKind::Stdio
        {
            stdio_count += 1;
            verify_stdio_peer_allowlist(
                report,
                &mut allowlist,
                format!("branches.{}.exec_allowlist", branch.id),
                &peer.endpoint,
                peer.sha256.as_deref(),
                "pin lowercase 64-char sha256 digest in [branches.peer] config",
            );
        }
    }

    for peer in &cfg.federation.peers {
        if peer.transport != PeerTransportKind::Stdio {
            continue;
        }
        stdio_count += 1;
        verify_stdio_peer_allowlist(
            report,
            &mut allowlist,
            format!("federation.peers.{}.exec_allowlist", peer.id),
            &peer.endpoint,
            peer.sha256.as_deref(),
            "pin lowercase 64-char sha256 digest in [[federation.peers]] config",
        );
    }

    if stdio_count == 0 {
        report.push(DoctorCheckEntry {
            id: "branches.exec_allowlist".to_owned(),
            status: DoctorStatus::Ok,
            message: "no stdio MCP binaries configured".to_owned(),
            fix: None,
        });
    }
}

fn check_local_peer_socket_entry(report: &mut DoctorReport, check_id: String, endpoint: &str) {
    let parsed = match EndpointUri::parse(endpoint) {
        Ok(uri) if uri.scheme() == EndpointScheme::Unix => uri,
        Ok(_) => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Fail,
                message: "unix peer endpoint must use unix:///path/to.sock (FED-020)".to_owned(),
                fix: Some("set endpoint to unix:///path/to.sock".to_owned()),
            });
            return;
        }
        Err(err) => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Fail,
                message: format!("invalid unix peer endpoint: {err} (FED-020)"),
                fix: Some("set endpoint to unix:///path/to.sock".to_owned()),
            });
            return;
        }
    };
    let Some(sock_str) = parsed.path() else {
        report.push(DoctorCheckEntry {
            id: check_id,
            status: DoctorStatus::Fail,
            message: "unix peer endpoint missing socket path (FED-020)".to_owned(),
            fix: Some("set endpoint to unix:///path/to.sock".to_owned()),
        });
        return;
    };
    let sock_path = Path::new(sock_str);
    match fs::symlink_metadata(sock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Fail,
                message: format!("refusing symlinked UDS socket path `{sock_str}` (FED-020)"),
                fix: Some(
                    "point endpoint directly to a non-symlink Unix domain socket created by the peer"
                        .to_owned(),
                ),
            });
        }
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt as _;
                if meta.file_type().is_socket() {
                    report.push(DoctorCheckEntry {
                        id: check_id,
                        status: DoctorStatus::Ok,
                        message: format!("unix peer socket `{sock_str}` present (non-symlink)"),
                        fix: None,
                    });
                } else {
                    report.push(DoctorCheckEntry {
                        id: check_id,
                        status: DoctorStatus::Fail,
                        message: format!(
                            "unix peer path `{sock_str}` is not a Unix domain socket (FED-020)"
                        ),
                        fix: Some(
                            "replace the file or directory with a peer Unix domain socket"
                                .to_owned(),
                        ),
                    });
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                report.push(DoctorCheckEntry {
                    id: check_id,
                    status: DoctorStatus::Skip,
                    message: format!(
                        "unix peer socket type check skipped on non-Unix host for `{sock_str}`"
                    ),
                    fix: None,
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Warn,
                message: format!(
                    "unix peer socket `{sock_str}` not currently listening (app may not be running yet)"
                ),
                fix: Some("start the local peer service before sending traffic".to_owned()),
            });
        }
        Err(err) => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Fail,
                message: format!(
                    "unable to inspect unix peer socket `{sock_str}` ({:?}) (FED-020)",
                    err.kind()
                ),
                fix: Some("verify parent directory permissions and socket path".to_owned()),
            });
        }
    }
}

fn check_local_peer_sockets(report: &mut DoctorReport, cfg: &GapConfig) {
    for branch in &cfg.branches {
        let Some(peer) = &branch.peer else {
            continue;
        };
        if peer.transport != PeerTransportKind::Unix {
            continue;
        }
        check_local_peer_socket_entry(
            report,
            format!("branches.{}.unix_socket", branch.id),
            &peer.endpoint,
        );
    }

    for peer in &cfg.federation.peers {
        if peer.transport != PeerTransportKind::Unix {
            continue;
        }
        check_local_peer_socket_entry(
            report,
            format!("federation.peers.{}.unix_socket", peer.id),
            &peer.endpoint,
        );
    }
}

fn resolve_enricher_doctor_secret(
    config_path: &Path,
    secret_ref: &SecretRef,
    field_path: &str,
) -> Result<SecretString, String> {
    match secret_ref {
        SecretRef::Env { var } => match std::env::var(var) {
            Ok(val) if !val.trim().is_empty() => Ok(SecretString::new(val)),
            Ok(_) => Err(format!(
                "`{field_path}` (`env://{var}`) is set but empty or whitespace-only"
            )),
            Err(_) => Err(format!(
                "`{field_path}` (`env://{var}`) is unset in environment"
            )),
        },
        SecretRef::File { path } => read_secret_file_strict(Path::new(path))
            .map_err(|err| match err {
                VaultError::InsecurePermissions { mode, .. } => format!(
                    "`{field_path}` (`{path}`) permissions {mode:#05o}; require 0600 or stricter (SEC-040)"
                ),
                VaultError::InvalidKey { .. } => format!(
                    "`{field_path}` (`{path}`) is a symlink or non-regular file (SEC-040)"
                ),
                VaultError::NotFound { .. } => {
                    format!("`{field_path}` (`{path}`) does not exist")
                }
                other => format!("`{field_path}` (`{path}`) unreadable: {other}"),
            })
            .and_then(|s| {
                let raw = s.expose_secret();
                if raw.trim().is_empty() {
                    Err(format!("`{field_path}` (`{path}`) is empty"))
                } else {
                    Ok(SecretString::new(raw.to_owned()))
                }
            }),
        SecretRef::Vault { .. } => {
            let sf = ServerFile::load(config_path)
                .map_err(|err| format!("failed loading config for `{field_path}`: {err}"))?;
            sf.resolve_secret(secret_ref, field_path)
                .map_err(|err| err.to_string())
        }
    }
}

fn push_s1_router(
    report: &mut DoctorReport,
    status: DoctorStatus,
    message: String,
    fix: Option<String>,
) {
    report.push(DoctorCheckEntry {
        id: "s1.router".to_owned(),
        status,
        message,
        fix,
    });
}

fn check_s1_router(report: &mut DoctorReport, config_path: &Path, cfg: &GapConfig) {
    let router = &cfg.router;
    let trimmed_model = router
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (provider_label, effective_model, is_remote) = match router.provider {
        RouterProviderConfig::Disabled => {
            push_s1_router(
                report,
                DoctorStatus::Ok,
                "provider=disabled (BaselineRouter active; INV-17)".to_owned(),
                None,
            );
            return;
        }
        RouterProviderConfig::LayaCandle => (
            "laya_candle",
            trimmed_model.unwrap_or("calibrated_default"),
            false,
        ),
        RouterProviderConfig::LayaOrt => ("laya_ort", trimmed_model.unwrap_or("default"), false),
        RouterProviderConfig::HttpSidecar => (
            "http_sidecar",
            trimmed_model.unwrap_or("http-sidecar"),
            true,
        ),
        RouterProviderConfig::ReceptronLaya => (
            "receptron_laya",
            trimmed_model.unwrap_or("convaiinnovations/laya"),
            true,
        ),
        RouterProviderConfig::LayaServe => (
            "laya_serve",
            trimmed_model.unwrap_or("convaiinnovations/laya"),
            true,
        ),
        RouterProviderConfig::Jev => ("jev", trimmed_model.unwrap_or("jev-latest"), true),
        RouterProviderConfig::JevLts => ("jev_lts", trimmed_model.unwrap_or("jev-1.16.0"), true),
        RouterProviderConfig::GeminiDecision1 => (
            "gemini_decision_1",
            trimmed_model.unwrap_or("gemini-decision-1"),
            true,
        ),
        RouterProviderConfig::GeminiDecisions => (
            "gemini_decisions",
            trimmed_model.unwrap_or("gemini-decision-2"),
            true,
        ),
    };

    if let Err(err) = parse_pqc_tls_mode(&router.pqc_tls_mode) {
        push_s1_router(
            report,
            DoctorStatus::Fail,
            format!(
                "provider={provider_label} model={effective_model} invalid `router.pqc_tls_mode`: {err}"
            ),
            Some(
                "set `router.pqc_tls_mode` to `hybrid_preferred`, `hybrid_strict`, or `classical_only`"
                    .to_owned(),
            ),
        );
        return;
    }

    if !is_remote {
        push_s1_router(
            report,
            DoctorStatus::Ok,
            format!(
                "provider={provider_label} model={effective_model} pqc_tls_mode={}",
                router.pqc_tls_mode.trim()
            ),
            None,
        );
        return;
    }

    let Some(endpoint) = router
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        push_s1_router(
            report,
            DoctorStatus::Fail,
            format!(
                "provider={provider_label} model={effective_model} missing `router.endpoint` (RTE-049)"
            ),
            Some("set `router.endpoint` to an http:// (local) or https:// URL".to_owned()),
        );
        return;
    };

    let parsed = match parse_target_url(endpoint) {
        Ok(p) => p,
        Err(err) => {
            push_s1_router(
                report,
                DoctorStatus::Fail,
                format!("provider={provider_label} invalid `router.endpoint` `{endpoint}`: {err}"),
                Some(
                    "use a valid http:// or https:// URL without userinfo or odd IP encodings"
                        .to_owned(),
                ),
            );
            return;
        }
    };

    if let Some(ip) = parsed.literal_ip
        && let Some(reason) = classify_blocked_ip(ip)
        && matches!(
            reason,
            BlockedIpReason::CloudMetadata
                | BlockedIpReason::LinkLocal
                | BlockedIpReason::Unspecified
                | BlockedIpReason::Multicast
                | BlockedIpReason::EmbeddedTunnelAddress
        )
    {
        push_s1_router(
            report,
            DoctorStatus::Fail,
            format!(
                "provider={provider_label} endpoint `{endpoint}` targets blocked SSRF range ({reason}, RTE-049, SEC-075)"
            ),
            Some("target a trusted local or https:// decision endpoint".to_owned()),
        );
        return;
    }

    if parsed.blocked_internal_hostname {
        push_s1_router(
            report,
            DoctorStatus::Fail,
            format!(
                "provider={provider_label} endpoint `{endpoint}` targets blocked internal/metadata hostname (RTE-049, SEC-075)"
            ),
            Some("target a trusted local or https:// decision endpoint".to_owned()),
        );
        return;
    }

    if cfg.profile == Profile::Prod
        && matches!(
            router.provider,
            RouterProviderConfig::Jev
                | RouterProviderConfig::JevLts
                | RouterProviderConfig::GeminiDecision1
                | RouterProviderConfig::GeminiDecisions
        )
        && router.api_key_secret.is_none()
    {
        push_s1_router(
            report,
            DoctorStatus::Fail,
            format!(
                "provider={provider_label} model={effective_model} requires `router.api_key_secret` when `profile = \"prod\"` (RTE-049, INV-15)"
            ),
            Some(
                "set `router.api_key_secret` to an `env://`, `file://`, or `secret://` reference"
                    .to_owned(),
            ),
        );
        return;
    }

    let secret_status = if let Some(ref sec_ref) = router.api_key_secret {
        if let Err(reason) =
            resolve_enricher_doctor_secret(config_path, sec_ref, "router.api_key_secret")
        {
            push_s1_router(
                report,
                DoctorStatus::Fail,
                reason,
                Some(
                    "configure the referenced environment variable, 0600 secret file, or vault entry"
                        .to_owned(),
                ),
            );
            return;
        }
        "configured(verified)"
    } else {
        "none"
    };

    let tls_note = if parsed.scheme == Scheme::Https {
        if let Some(ref ca_ref) = router.tls_ca_secret {
            let ca_sec =
                match resolve_enricher_doctor_secret(config_path, ca_ref, "router.tls_ca_secret") {
                    Ok(sec) => sec,
                    Err(reason) => {
                        push_s1_router(
                            report,
                            DoctorStatus::Fail,
                            reason,
                            Some("fix `router.tls_ca_secret`".to_owned()),
                        );
                        return;
                    }
                };
            if let Err(err) = validate_enricher_tls_pem_mode(
                ca_sec.expose_secret().as_bytes(),
                false,
                None,
                None,
                &router.pqc_tls_mode,
            ) {
                push_s1_router(
                    report,
                    DoctorStatus::Fail,
                    format!("invalid `router.tls_ca_secret` PEM: {err}"),
                    Some("supply valid PEM-encoded CA certificate(s)".to_owned()),
                );
                return;
            }
            "custom(tls_ca_secret)"
        } else if router.use_system_ca_bundle {
            let Some(bundle) = resolve_system_ca_bundle_pem() else {
                push_s1_router(
                    report,
                    DoctorStatus::Fail,
                    "https:// router endpoint could not locate a readable system CA bundle and `router.tls_ca_secret` is unset (RTE-049)".to_owned(),
                    Some("set `router.tls_ca_secret` or `SSL_CERT_FILE`".to_owned()),
                );
                return;
            };
            if let Err(err) =
                validate_enricher_tls_pem_mode(&bundle, true, None, None, &router.pqc_tls_mode)
            {
                push_s1_router(
                    report,
                    DoctorStatus::Fail,
                    format!("system CA bundle contains no valid WebPKI roots: {err}"),
                    Some("set `router.tls_ca_secret` to a valid PEM CA bundle".to_owned()),
                );
                return;
            }
            "system_ca_bundle"
        } else {
            push_s1_router(
                report,
                DoctorStatus::Fail,
                "https:// router endpoint requires `router.tls_ca_secret` when `use_system_ca_bundle = false` (RTE-049)".to_owned(),
                Some(
                    "set `router.tls_ca_secret` or enable `router.use_system_ca_bundle = true`"
                        .to_owned(),
                ),
            );
            return;
        }
    } else {
        let is_cloud = endpoint_is_statically_cloud(endpoint, false);
        if is_cloud
            || matches!(
                router.provider,
                RouterProviderConfig::Jev
                    | RouterProviderConfig::JevLts
                    | RouterProviderConfig::GeminiDecision1
                    | RouterProviderConfig::GeminiDecisions
            )
        {
            push_s1_router(
                report,
                DoctorStatus::Fail,
                format!(
                    "provider={provider_label} cloud router endpoint `{endpoint}` uses cleartext http://; require https:// (RTE-049, SEC-075)"
                ),
                Some("switch `router.endpoint` to https://".to_owned()),
            );
            return;
        }
        "none(cleartext)"
    };

    let (status, deprecation_note, fix) = match (cfg.profile, router.provider, effective_model) {
        (Profile::Prod, RouterProviderConfig::Jev, "jev-latest") => (
            DoctorStatus::Warn,
            " warning=rolling `jev-latest` in prod (RTE-051)",
            Some(
                "upgrade `[router].provider = \"jev_lts\"` / pin `model = \"jev-1.16.0\"` (Jev 1.16.0 LTSafe) for production stability (RTE-051)"
                    .to_owned(),
            ),
        ),
        (Profile::Prod, RouterProviderConfig::JevLts, "jev-latest") => (
            DoctorStatus::Warn,
            " warning=rolling `jev-latest` in prod (RTE-051)",
            Some(
                "pin `[router].model = \"jev-1.16.0\"` (Jev 1.16.0 LTSafe) for production stability (RTE-051)"
                    .to_owned(),
            ),
        ),
        (Profile::Prod, RouterProviderConfig::ReceptronLaya, _) => (
            DoctorStatus::Warn,
            " warning=legacy `receptron_laya` in prod (RTE-051)",
            Some(
                "upgrade `[router].provider = \"laya_serve\"` (`NandhaKishorM/laya` 0.6.0 / `Vega-U`, RTE-047, RTE-051)"
                    .to_owned(),
            ),
        ),
        (Profile::Prod, RouterProviderConfig::GeminiDecision1, _) => (
            DoctorStatus::Warn,
            " warning=legacy `gemini_decision_1` in prod (RTE-051)",
            Some(
                "upgrade `[router].provider = \"gemini_decisions\"` (`gemini-decision-2`, RTE-048, RTE-051)"
                    .to_owned(),
            ),
        ),
        (Profile::Prod, RouterProviderConfig::GeminiDecisions, "gemini-decision-1") => (
            DoctorStatus::Warn,
            " warning=legacy `gemini-decision-1` in prod (RTE-051)",
            Some(
                "upgrade `[router].model = \"gemini-decision-2\"` (RTE-048, RTE-051)".to_owned(),
            ),
        ),
        _ => (DoctorStatus::Ok, "", None),
    };

    push_s1_router(
        report,
        status,
        format!(
            "provider={provider_label} model={effective_model} endpoint={endpoint} tls={tls_note} pqc_tls_mode={} secret={secret_status}{deprecation_note}",
            router.pqc_tls_mode.trim()
        ),
        fix,
    );
}

fn push_enricher_fail(report: &mut DoctorReport, message: String, fix: &str) {
    report.push(DoctorCheckEntry {
        id: "ingest.enricher".to_owned(),
        status: DoctorStatus::Fail,
        message,
        fix: Some(fix.to_owned()),
    });
}

fn check_ingest_enricher(report: &mut DoctorReport, config_path: &Path, cfg: &GapConfig) {
    let enricher = &cfg.ingest.enricher;
    let provider_label = match enricher.provider {
        EnricherProviderKind::Null => {
            report.push(DoctorCheckEntry {
                id: "ingest.enricher".to_owned(),
                status: DoctorStatus::Ok,
                message:
                    "provider=null (deterministic passthrough; zero outbound LLM calls, ING-030)"
                        .to_owned(),
                fix: None,
            });
            return;
        }
        EnricherProviderKind::Heuristic => {
            report.push(DoctorCheckEntry {
                id: "ingest.enricher".to_owned(),
                status: DoctorStatus::Ok,
                message: "provider=heuristic (deterministic offline constrained enricher; zero outbound LLM calls, ING-030)"
                    .to_owned(),
                fix: None,
            });
            return;
        }
        EnricherProviderKind::OpenaiCompatible => "openai_compatible",
        EnricherProviderKind::Anthropic => "anthropic",
    };

    let Some(endpoint) = enricher
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        push_enricher_fail(
            report,
            format!("provider={provider_label} missing `ingest.enricher.endpoint` (ING-036)"),
            "set `ingest.enricher.endpoint` to an http:// (local) or https:// URL",
        );
        return;
    };

    if enricher
        .model
        .as_deref()
        .is_none_or(|m| m.trim().is_empty())
    {
        push_enricher_fail(
            report,
            format!("provider={provider_label} missing `ingest.enricher.model` (ING-036)"),
            "set `ingest.enricher.model`",
        );
        return;
    }

    let parsed = match parse_target_url(endpoint) {
        Ok(p) => p,
        Err(err) => {
            push_enricher_fail(
                report,
                format!("invalid `ingest.enricher.endpoint` `{endpoint}`: {err}"),
                "use a valid http:// or https:// URL without userinfo or odd IP encodings",
            );
            return;
        }
    };

    let local_cidrs = match parse_local_cidrs(&enricher.local_cidrs) {
        Ok(c) => c,
        Err(err) => {
            push_enricher_fail(
                report,
                err.to_string(),
                "restrict `ingest.enricher.local_cidrs` to loopback/RFC1918/RFC4193/RFC6598 prefixes",
            );
            return;
        }
    };

    if let Err(err) = parse_pqc_tls_mode(&enricher.pqc_tls_mode) {
        push_enricher_fail(
            report,
            err.to_string(),
            "set `ingest.enricher.pqc_tls_mode` to `hybrid_preferred`, `hybrid_strict`, or `classical_only`",
        );
        return;
    }

    let locality_label = if let Some(ip) = parsed.literal_ip {
        if let Some(reason) = classify_blocked_ip(ip)
            && matches!(
                reason,
                BlockedIpReason::CloudMetadata
                    | BlockedIpReason::LinkLocal
                    | BlockedIpReason::Unspecified
                    | BlockedIpReason::Multicast
                    | BlockedIpReason::EmbeddedTunnelAddress
            )
        {
            push_enricher_fail(
                report,
                format!(
                    "provider={provider_label} endpoint `{endpoint}` targets blocked SSRF range ({reason}, ING-037, SEC-075)"
                ),
                "target a trusted local or https:// provider endpoint",
            );
            return;
        }
        let is_local = ip.is_loopback() || local_cidrs.iter().any(|c| c.contains(ip));
        if !is_local {
            if parsed.scheme == Scheme::Http {
                push_enricher_fail(
                    report,
                    format!(
                        "cloud enricher endpoint `{endpoint}` uses cleartext http://; require https:// (ING-037)"
                    ),
                    "switch `ingest.enricher.endpoint` to https://",
                );
                return;
            }
            if !enricher.allow_cloud_enrichment {
                push_enricher_fail(
                    report,
                    format!(
                        "cloud enricher endpoint `{endpoint}` blocked while `allow_cloud_enrichment = false` (ING-033)"
                    ),
                    "set `ingest.enricher.allow_cloud_enrichment = true` or use a local endpoint",
                );
                return;
            }
            "cloud"
        } else {
            "local"
        }
    } else if parsed.normalized_host == "localhost" {
        "local(localhost)"
    } else if parsed.blocked_internal_hostname {
        push_enricher_fail(
            report,
            format!(
                "provider={provider_label} endpoint `{endpoint}` targets blocked internal/metadata hostname (ING-037, SEC-075)"
            ),
            "use an explicit IP/hostname covered by `local_cidrs` or a public https:// endpoint",
        );
        return;
    } else if endpoint_is_statically_cloud(endpoint, !local_cidrs.is_empty()) {
        if parsed.scheme == Scheme::Http {
            push_enricher_fail(
                report,
                format!(
                    "cloud enricher endpoint `{endpoint}` uses cleartext http://; require https:// (ING-037)"
                ),
                "switch `ingest.enricher.endpoint` to https://",
            );
            return;
        }
        if !enricher.allow_cloud_enrichment {
            push_enricher_fail(
                report,
                format!(
                    "cloud enricher endpoint `{endpoint}` blocked while `allow_cloud_enrichment = false` (ING-033)"
                ),
                "set `ingest.enricher.allow_cloud_enrichment = true` or use a local endpoint",
            );
            return;
        }
        "cloud"
    } else {
        "dns-pinned(local_cidrs)"
    };

    if parsed.scheme == Scheme::Http && !enricher.allow_insecure_http {
        push_enricher_fail(
            report,
            format!(
                "cleartext http:// endpoint `{endpoint}` requires `ingest.enricher.allow_insecure_http = true` (ING-037)"
            ),
            "use https:// or set `allow_insecure_http = true` for loopback/local_cidrs only",
        );
        return;
    }

    if enricher.provider == EnricherProviderKind::Anthropic
        && enricher.allow_cloud_enrichment
        && enricher.api_key_secret.is_none()
    {
        push_enricher_fail(
            report,
            "provider=anthropic with `allow_cloud_enrichment = true` requires `ingest.enricher.api_key_secret` (ING-036, INV-15)".to_owned(),
            "set `ingest.enricher.api_key_secret` to an `env://`, `file://`, or `secret://` reference",
        );
        return;
    }

    let secret_status = if let Some(ref sec_ref) = enricher.api_key_secret {
        if let Err(reason) =
            resolve_enricher_doctor_secret(config_path, sec_ref, "ingest.enricher.api_key_secret")
        {
            push_enricher_fail(
                report,
                reason,
                "configure the referenced environment variable, 0600 secret file, or vault entry",
            );
            return;
        }
        "configured(verified)"
    } else {
        "none"
    };

    if enricher.tls_client_cert_secret.is_some() != enricher.tls_client_key_secret.is_some() {
        push_enricher_fail(
            report,
            "`ingest.enricher.tls_client_cert_secret` and `tls_client_key_secret` must both be set or both omitted (INV-15)".to_owned(),
            "provide both mTLS client certificate and private key secret references",
        );
        return;
    }

    let client_cert = match enricher.tls_client_cert_secret.as_ref() {
        Some(c_ref) => match resolve_enricher_doctor_secret(
            config_path,
            c_ref,
            "ingest.enricher.tls_client_cert_secret",
        ) {
            Ok(sec) => Some(sec),
            Err(reason) => {
                push_enricher_fail(
                    report,
                    reason,
                    "fix `ingest.enricher.tls_client_cert_secret`",
                );
                return;
            }
        },
        None => None,
    };

    let client_key = match enricher.tls_client_key_secret.as_ref() {
        Some(k_ref) => match resolve_enricher_doctor_secret(
            config_path,
            k_ref,
            "ingest.enricher.tls_client_key_secret",
        ) {
            Ok(sec) => Some(sec),
            Err(reason) => {
                push_enricher_fail(
                    report,
                    reason,
                    "fix `ingest.enricher.tls_client_key_secret`",
                );
                return;
            }
        },
        None => None,
    };

    let tls_note = if parsed.scheme == Scheme::Https {
        let cert_bytes = client_cert.as_ref().map(|s| s.expose_secret().as_bytes());
        let key_bytes = client_key.as_ref().map(|s| s.expose_secret().as_bytes());
        if let Some(ref ca_ref) = enricher.tls_ca_secret {
            let ca_sec = match resolve_enricher_doctor_secret(
                config_path,
                ca_ref,
                "ingest.enricher.tls_ca_secret",
            ) {
                Ok(sec) => sec,
                Err(reason) => {
                    push_enricher_fail(report, reason, "fix `ingest.enricher.tls_ca_secret`");
                    return;
                }
            };
            if let Err(err) = validate_enricher_tls_pem_mode(
                ca_sec.expose_secret().as_bytes(),
                false,
                cert_bytes,
                key_bytes,
                &enricher.pqc_tls_mode,
            ) {
                push_enricher_fail(
                    report,
                    format!("invalid `ingest.enricher.tls_ca_secret` PEM: {err}"),
                    "supply valid PEM-encoded CA certificate(s) and matching mTLS keypair",
                );
                return;
            }
            "custom(tls_ca_secret)"
        } else if enricher.use_system_ca_bundle {
            let Some(bundle) = resolve_system_ca_bundle_pem() else {
                push_enricher_fail(
                    report,
                    "https:// enricher endpoint could not locate a readable system CA bundle and `tls_ca_secret` is unset (ING-037)".to_owned(),
                    "set `ingest.enricher.tls_ca_secret` or `SSL_CERT_FILE`",
                );
                return;
            };
            if let Err(err) = validate_enricher_tls_pem_mode(
                &bundle,
                true,
                cert_bytes,
                key_bytes,
                &enricher.pqc_tls_mode,
            ) {
                push_enricher_fail(
                    report,
                    format!("system CA bundle contains no valid WebPKI roots: {err}"),
                    "set `ingest.enricher.tls_ca_secret` to a valid PEM CA bundle",
                );
                return;
            }
            "system_ca_bundle"
        } else {
            push_enricher_fail(
                report,
                "https:// enricher endpoint requires `tls_ca_secret` when `use_system_ca_bundle = false` (ING-037)".to_owned(),
                "set `ingest.enricher.tls_ca_secret` or enable `use_system_ca_bundle = true`",
            );
            return;
        }
    } else {
        "none(cleartext)"
    };

    let (status, insecure_notice, fix) = if enricher.allow_insecure_http {
        (
            DoctorStatus::Warn,
            "allow_insecure_http=true (notice: cleartext http:// allowed only for Local endpoints)",
            Some("prefer https:// or keep endpoint strictly on loopback/local_cidrs".to_owned()),
        )
    } else {
        (DoctorStatus::Ok, "allow_insecure_http=false", None)
    };

    report.push(DoctorCheckEntry {
        id: "ingest.enricher".to_owned(),
        status,
        message: format!(
            "provider={provider_label} endpoint={endpoint} locality={locality_label} allow_cloud_enrichment={} {insecure_notice} tls={tls_note} pqc_tls_mode={} secret={secret_status}",
            enricher.allow_cloud_enrichment, enricher.pqc_tls_mode
        ),
        fix,
    });
}

fn check_embeddings_provider(report: &mut DoctorReport, config_path: &Path, cfg: &GapConfig) {
    let base_dir = match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let (legacy_status, message, fix) =
        crate::doctor::evaluate_embeddings_provider_check(cfg, config_path, base_dir);
    let status = match legacy_status {
        crate::doctor::CheckStatus::Ok => DoctorStatus::Ok,
        crate::doctor::CheckStatus::Warn => DoctorStatus::Warn,
        crate::doctor::CheckStatus::Fail => DoctorStatus::Fail,
        crate::doctor::CheckStatus::Skipped => DoctorStatus::Skip,
    };
    report.push(DoctorCheckEntry {
        id: "embeddings.provider".to_owned(),
        status,
        message,
        fix,
    });
}

fn check_runtime_and_fast_path(report: &mut DoctorReport, cfg: &GapConfig) {
    let topology = match cfg.server.runtime.topology {
        RuntimeTopology::WorkStealing => "work_stealing",
        RuntimeTopology::ThreadPerCore => "thread_per_core",
    };
    let wait = match cfg.server.runtime.wait_strategy {
        WaitStrategy::Blocking => "blocking",
        WaitStrategy::Adaptive => "adaptive",
        WaitStrategy::Yield => "yield",
        WaitStrategy::BusySpin => "busy_spin",
    };
    report.push(DoctorCheckEntry {
        id: "runtime.lmax_profile".to_owned(),
        status: DoctorStatus::Ok,
        message: format!(
            "topology={topology} shards={} wait_strategy={wait} tcp_nodelay={} listen_backlog={} operation_cache={} (cap={}) pre_parse_response_cache={} micro_batch={} (window_us={}, max_batch={}, ring={})",
            cfg.server.runtime.effective_shards(),
            cfg.server.runtime.tcp_nodelay,
            cfg.server.runtime.listen_backlog,
            cfg.gateway.fast_path.operation_cache_enabled,
            cfg.gateway.fast_path.operation_cache_max_entries,
            cfg.gateway.fast_path.pre_parse_response_cache,
            cfg.exec.micro_batch.enabled,
            cfg.exec.micro_batch.window_us,
            cfg.exec.micro_batch.max_batch,
            cfg.exec.micro_batch.ring_capacity,
        ),
        fix: None,
    });
}

fn simd_tier_label(tier: SimdTier) -> &'static str {
    match tier {
        SimdTier::Scalar => "scalar",
        SimdTier::Neon => "neon",
        SimdTier::NeonDotProd => "neon_dot_prod",
        SimdTier::Avx2 => "avx2",
        SimdTier::Avx512Vnni => "avx512_vnni",
    }
}

fn vector_quant_mode_label(mode: VectorQuantMode) -> &'static str {
    match mode {
        VectorQuantMode::Auto => "auto",
        VectorQuantMode::Float32 => "float32",
        VectorQuantMode::Sq8 => "sq8",
        VectorQuantMode::Binary1Bit => "binary_1bit",
    }
}

fn negative_only_filter_self_test() -> bool {
    const SENTINELS: &[&[u8]] = &[
        b"tenant-a:op:1",
        b"tenant-a:op:2",
        b"tenant-b:op:1",
        b"tenant-b:key:alpha",
    ];
    let mut filter = SplitBlockBloomFilter::new(SENTINELS.len(), 0.01);
    for key in SENTINELS {
        filter.insert_bytes(key);
    }
    SENTINELS.iter().all(|key| filter.contains_bytes(key))
}

fn check_adaptive_engine(report: &mut DoctorReport, cfg: &GapConfig) {
    let hw = HardwareProfile::detect();
    let engine = &cfg.engine;
    let hw_summary = format!(
        "simd_tier={} cache_line_bytes={} logical_cores={} recommended_hot_shards={} recommended_bg_threads={} bloom_semi_join={} idempotency_shield={} quantized_vector_mode={} redactor_automaton={} cedar_bitset_eval={} slot_pool_ring={} unsafe_policy=forbid",
        simd_tier_label(hw.simd_tier),
        hw.cache_line_bytes,
        hw.logical_cores,
        hw.recommended_hot_shards,
        hw.recommended_bg_threads,
        engine.bloom_semi_join,
        engine.idempotency_shield,
        vector_quant_mode_label(engine.quantized_vector_mode),
        engine.redactor_automaton,
        engine.cedar_bitset_eval,
        engine.slot_pool_ring,
    );

    if let Err(err) = engine.validate() {
        report.push(DoctorCheckEntry {
            id: "engine.adaptive".to_owned(),
            status: DoctorStatus::Fail,
            message: format!("invalid [engine] configuration: {err}; {hw_summary}"),
            fix: Some(
                "set engine.semi_join_selectivity_threshold in 0.0..=1.0, engine.bloom_fpr in 1e-6..=0.5, and engine.max_bloom_bytes in 1024..=4194304"
                    .to_owned(),
            ),
        });
        return;
    }

    if !negative_only_filter_self_test() {
        report.push(DoctorCheckEntry {
            id: "engine.adaptive".to_owned(),
            status: DoctorStatus::Fail,
            message: format!("negative-only SplitBlockBloomFilter self-test reported false negative; {hw_summary}"),
            fix: Some("inspect gap-core SplitBlockBloomFilter hashing and block indexing (OPT-001, OPT-002)".to_owned()),
        });
        return;
    }

    report.push(DoctorCheckEntry {
        id: "engine.adaptive".to_owned(),
        status: DoctorStatus::Ok,
        message: format!(
            "{hw_summary} semi_join_selectivity_threshold={} bloom_fpr={} max_bloom_bytes={} filter_self_test=ok",
            engine.semi_join_selectivity_threshold, engine.bloom_fpr, engine.max_bloom_bytes
        ),
        fix: None,
    });
}

const fn retrieval_mode_label(mode: RetrievalMode) -> &'static str {
    match mode {
        RetrievalMode::Vectorless => "vectorless",
        RetrievalMode::Hybrid => "hybrid",
        RetrievalMode::DenseOnly => "dense_only",
    }
}

const fn docs_kind_label(kind: DocsBranchKind) -> &'static str {
    match kind {
        DocsBranchKind::Obsidian => "obsidian",
        DocsBranchKind::Docs => "docs",
        DocsBranchKind::Pdf => "pdf",
        DocsBranchKind::Office => "office",
    }
}

const fn a2a_profile_label(profile: A2aRuntimeProfile) -> &'static str {
    match profile {
        A2aRuntimeProfile::Lite => "lite",
        A2aRuntimeProfile::Enterprise => "enterprise",
    }
}

fn resolve_doctor_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn check_m22_dir_readable(
    report: &mut DoctorReport,
    check_id: String,
    label: &str,
    path: &Path,
    fix: &str,
) -> bool {
    match fs::read_dir(path) {
        Ok(_) => true,
        Err(err) => {
            report.push(DoctorCheckEntry {
                id: check_id,
                status: DoctorStatus::Warn,
                message: format!(
                    "{label} `{}` is not readable: {}",
                    path.display(),
                    err.kind()
                ),
                fix: Some(fix.to_owned()),
            });
            false
        }
    }
}

fn check_m22_branches_and_a2a(report: &mut DoctorReport, config_path: &Path, cfg: &GapConfig) {
    let base_dir = match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut allowlist = ExecAllowList::new();

    for branch in &cfg.branches {
        if let Some(ref code) = branch.code {
            let mode = retrieval_mode_label(code.retrieval_mode);
            let mut plugin_ok = true;
            for plugin in &code.external_grammar_plugins {
                let p_path = Path::new(&plugin.command);
                match allowlist
                    .register(p_path, Some(&plugin.sha256))
                    .and_then(|_| allowlist.verify_before_launch(p_path))
                {
                    Ok(verified) => report.push(DoctorCheckEntry {
                        id: format!("branches.{}.code.plugin.{}", branch.id, plugin.language),
                        status: DoctorStatus::Ok,
                        message: format!(
                            "external grammar plugin `{}` verified sha256={}...",
                            verified.canonical_path.display(),
                            &verified.sha256_hex[..12.min(verified.sha256_hex.len())]
                        ),
                        fix: None,
                    }),
                    Err(err) => {
                        plugin_ok = false;
                        report.push(DoctorCheckEntry {
                            id: format!("branches.{}.code.plugin.{}", branch.id, plugin.language),
                            status: DoctorStatus::Fail,
                            message: format!(
                                "external grammar plugin `{}` failed sha256/existence check: {err} (KGR-010)",
                                plugin.command
                            ),
                            fix: Some(
                                "verify absolute plugin path exists and matches pinned lowercase 64-hex sha256"
                                    .to_owned(),
                            ),
                        });
                    }
                }
            }
            report.push(DoctorCheckEntry {
                id: format!("branches.{}.code", branch.id),
                status: if plugin_ok {
                    DoctorStatus::Ok
                } else {
                    DoctorStatus::Warn
                },
                message: format!(
                    "retrieval_mode={mode} (vectorless default=true) enabled_languages={} external_grammar_plugins={}",
                    if code.enabled_languages.is_empty() {
                        "all-compiled".to_owned()
                    } else {
                        code.enabled_languages.join(",")
                    },
                    code.external_grammar_plugins.len()
                ),
                fix: None,
            });
            for wasm_plugin in &code.wasm_grammar_plugins {
                let w_path = Path::new(&wasm_plugin.module_path);
                let check_id = format!(
                    "branches.{}.code.wasm_plugin.{}",
                    branch.id, wasm_plugin.language
                );
                let max_bytes: u64 = 32 * 1024 * 1024;
                let read_res = (|| -> Result<Vec<u8>, String> {
                    use std::io::Read as _;
                    let meta_pre =
                        fs::symlink_metadata(w_path).map_err(|e| format!("stat failed: {e}"))?;
                    if meta_pre.file_type().is_symlink() || !meta_pre.file_type().is_file() {
                        return Err("must be a regular non-symlink file".to_owned());
                    }
                    let file = fs::File::open(w_path).map_err(|e| format!("open failed: {e}"))?;
                    let meta = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
                    if !meta.file_type().is_file() {
                        return Err("must be a regular non-symlink file".to_owned());
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt as _;
                        if meta_pre.dev() != meta.dev() || meta_pre.ino() != meta.ino() {
                            return Err(
                                "file changed between lstat and open (TOCTOU rejected)".to_owned()
                            );
                        }
                    }
                    if meta.len() > max_bytes {
                        return Err(format!("size {} exceeds 32 MiB cap", meta.len()));
                    }
                    let mut buf = Vec::new();
                    file.take(max_bytes + 1)
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("read failed: {e}"))?;
                    if (buf.len() as u64) > max_bytes {
                        return Err("module grew past 32 MiB cap during read".to_owned());
                    }
                    Ok(buf)
                })();
                match read_res {
                    Ok(bytes) => {
                        let actual_hex = gap_sec::authn::crypto::hex_encode(
                            &gap_sec::authn::crypto::sha256(&bytes),
                        );
                        if gap_sec::authn::crypto::ct_eq(
                            actual_hex.as_bytes(),
                            wasm_plugin.sha256.to_ascii_lowercase().as_bytes(),
                        ) {
                            report.push(DoctorCheckEntry {
                                id: check_id,
                                status: DoctorStatus::Ok,
                                message: format!(
                                    "WASM grammar `{}` verified sha256={}... max_fuel={} max_memory_bytes={}",
                                    wasm_plugin.module_path,
                                    &actual_hex[..12],
                                    wasm_plugin.max_fuel,
                                    wasm_plugin.max_memory_bytes
                                ),
                                fix: None,
                            });
                        } else {
                            report.push(DoctorCheckEntry {
                                id: check_id,
                                status: DoctorStatus::Fail,
                                message: format!(
                                    "WASM grammar `{}` sha256 mismatch (KGR-015, SEC-061)",
                                    wasm_plugin.module_path
                                ),
                                fix: Some("update `sha256` to match the pinned `.wasm` digest".to_owned()),
                            });
                        }
                    }
                    Err(err) => report.push(DoctorCheckEntry {
                        id: check_id,
                        status: DoctorStatus::Fail,
                        message: format!(
                            "WASM grammar `{}` check failed: {err} (KGR-015)",
                            wasm_plugin.module_path
                        ),
                        fix: Some("install a regular non-symlink `.wasm` <= 32 MiB matching pinned sha256".to_owned()),
                    }),
                }
            }
        }

        if let Some(ref lsp) = branch.lsp {
            let root = resolve_doctor_path(base_dir, &lsp.root_dir);
            let _ = check_m22_dir_readable(
                report,
                format!("branches.{}.lsp.root_dir", branch.id),
                "LSP root_dir",
                &root,
                "create the workspace root directory or adjust `[branches.lsp].root_dir`",
            );
            if cfg.profile == Profile::Prod && lsp.allow_unpinned_dev {
                report.push(DoctorCheckEntry {
                    id: format!("branches.{}.lsp.pinning", branch.id),
                    status: DoctorStatus::Fail,
                    message:
                        "allow_unpinned_dev = true is forbidden when profile = \"prod\" (LSP-003)"
                            .to_owned(),
                    fix: Some(
                        "set allow_unpinned_dev = false and pin 64-hex sha256 on every LSP server"
                            .to_owned(),
                    ),
                });
            }
            if lsp.servers.is_empty() {
                report.push(DoctorCheckEntry {
                    id: format!("branches.{}.lsp", branch.id),
                    status: DoctorStatus::Warn,
                    message: "no LSP servers configured; falls back to `gap-ngc-code` vectorless AST index (LSP-001)"
                        .to_owned(),
                    fix: Some("add `[[branches.lsp.servers]]` entries to enable live LSP semantics".to_owned()),
                });
            }
            for srv in &lsp.servers {
                let srv_path = Path::new(&srv.command);
                let check_id = format!("branches.{}.lsp.server.{}", branch.id, srv.language);
                if !srv_path.exists() {
                    report.push(DoctorCheckEntry {
                        id: check_id,
                        status: DoctorStatus::Warn,
                        message: format!(
                            "LSP binary `{}` not found; runtime falls back to `gap-ngc-code` (GAP_UNSUPPORTED_FEATURE, LSP-002)",
                            srv.command
                        ),
                        fix: Some(format!(
                            "install `{}` or remove this server entry to rely on `gap-ngc-code`",
                            srv.language
                        )),
                    });
                    continue;
                }
                match srv.sha256.as_deref() {
                    Some(expected_sha) => match allowlist
                        .register(srv_path, Some(expected_sha))
                        .and_then(|_| allowlist.verify_before_launch(srv_path))
                    {
                        Ok(verified) => report.push(DoctorCheckEntry {
                            id: check_id,
                            status: DoctorStatus::Ok,
                            message: format!(
                                "LSP server `{}` verified sha256={}...",
                                verified.canonical_path.display(),
                                &verified.sha256_hex[..12.min(verified.sha256_hex.len())]
                            ),
                            fix: None,
                        }),
                        Err(err) => report.push(DoctorCheckEntry {
                            id: check_id,
                            status: DoctorStatus::Fail,
                            message: format!(
                                "LSP server `{}` pinning verification failed: {err} (LSP-003)",
                                srv.command
                            ),
                            fix: Some(
                                "update `sha256` to match the installed binary digest".to_owned(),
                            ),
                        }),
                    },
                    None if lsp.allow_unpinned_dev && cfg.profile == Profile::Dev => {
                        report.push(DoctorCheckEntry {
                            id: check_id,
                            status: DoctorStatus::Warn,
                            message: format!(
                                "LSP server `{}` present but unpinned (`allow_unpinned_dev = true`, dev only)",
                                srv.command
                            ),
                            fix: Some("pin a 64-hex `sha256` before promoting to prod".to_owned()),
                        });
                    }
                    None => report.push(DoctorCheckEntry {
                        id: check_id,
                        status: DoctorStatus::Fail,
                        message: format!(
                            "LSP server `{}` missing pinned `sha256` (LSP-003)",
                            srv.command
                        ),
                        fix: Some("pin a lowercase 64-hex `sha256` digest".to_owned()),
                    }),
                }
            }
        }

        if let Some(ref docs) = branch.docs {
            let root = resolve_doctor_path(base_dir, &docs.root_dir);
            let readable = check_m22_dir_readable(
                report,
                format!("branches.{}.docs.root_dir", branch.id),
                "docs root_dir",
                &root,
                "create the docs/vault directory or fix `[branches.docs].root_dir`",
            );
            let lo_status = match docs.libreoffice_bin.as_deref() {
                None => {
                    report.push(DoctorCheckEntry {
                        id: format!("branches.{}.docs.libreoffice", branch.id),
                        status: DoctorStatus::Ok,
                        message: "libreoffice_bin unset; Tier-1 pure-Rust PDF/Office extraction active (Tier-2 returns GAP_UNSUPPORTED_FEATURE)"
                            .to_owned(),
                        fix: None,
                    });
                    "tier1-only"
                }
                Some(bin) if cfg.profile == Profile::Prod && !docs.libreoffice_sandbox => {
                    report.push(DoctorCheckEntry {
                        id: format!("branches.{}.docs.libreoffice", branch.id),
                        status: DoctorStatus::Fail,
                        message: format!(
                            "libreoffice_bin `{bin}` configured with libreoffice_sandbox = false in prod (DOC-005, SEC-070)"
                        ),
                        fix: Some("set `libreoffice_sandbox = true` in prod profile".to_owned()),
                    });
                    "sandbox-violation"
                }
                Some(bin) if !Path::new(bin).is_file() => {
                    report.push(DoctorCheckEntry {
                        id: format!("branches.{}.docs.libreoffice", branch.id),
                        status: DoctorStatus::Warn,
                        message: format!(
                            "libreoffice_bin `{bin}` not found; Tier-2 conversion will return GAP_UNSUPPORTED_FEATURE (DOC-005)"
                        ),
                        fix: Some(
                            "install LibreOffice headless or unset `libreoffice_bin`".to_owned(),
                        ),
                    });
                    "missing"
                }
                Some(bin) => {
                    report.push(DoctorCheckEntry {
                        id: format!("branches.{}.docs.libreoffice", branch.id),
                        status: if docs.libreoffice_sandbox {
                            DoctorStatus::Ok
                        } else {
                            DoctorStatus::Warn
                        },
                        message: format!(
                            "libreoffice_bin `{bin}` detected (libreoffice_sandbox={})",
                            docs.libreoffice_sandbox
                        ),
                        fix: if docs.libreoffice_sandbox {
                            None
                        } else {
                            Some("enable `libreoffice_sandbox = true`".to_owned())
                        },
                    });
                    "present"
                }
            };
            if readable {
                report.push(DoctorCheckEntry {
                    id: format!("branches.{}.docs", branch.id),
                    status: DoctorStatus::Ok,
                    message: format!(
                        "kind={} retrieval_mode={} denied_globs={} denied_tags={} allow_office_write={} libreoffice={lo_status}",
                        docs_kind_label(docs.kind),
                        retrieval_mode_label(docs.retrieval_mode),
                        docs.denied_globs.len(),
                        docs.denied_tags.len(),
                        docs.allow_office_write
                    ),
                    fix: None,
                });
            }
            if let Some(ref uno) = docs.uno_bridge {
                let check_id = format!("branches.{}.docs.uno_bridge", branch.id);
                let ep = uno.endpoint.trim();
                let effective_write = uno.allow_live_write && docs.allow_office_write;
                if let Some(sock_path) = ep.strip_prefix("unix://") {
                    let sp = Path::new(sock_path);
                    let (status, msg, fix) = match fs::symlink_metadata(sp) {
                        Err(_) => (
                            DoctorStatus::Warn,
                            format!(
                                "transport=unix endpoint={ep} socket_present=false allow_live_write={} effective_write={effective_write} (DOC-013)",
                                uno.allow_live_write
                            ),
                            Some(
                                "start LibreOffice with the GAP UNO `.oxt` bridge extension"
                                    .to_owned(),
                            ),
                        ),
                        Ok(meta) => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
                                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                                    (
                                        DoctorStatus::Fail,
                                        format!(
                                            "transport=unix endpoint={ep} is a symlink or non-socket (DOC-013, L3)"
                                        ),
                                        Some(
                                            "remove non-socket file and restart UNO bridge"
                                                .to_owned(),
                                        ),
                                    )
                                } else if meta.permissions().mode() & 0o077 != 0 {
                                    (
                                        DoctorStatus::Fail,
                                        format!(
                                            "transport=unix endpoint={ep} permissions {:04o} exceed 0600 (SEC-040, L3)",
                                            meta.permissions().mode() & 0o777
                                        ),
                                        Some("restrict UNO socket permissions to 0600".to_owned()),
                                    )
                                } else {
                                    (
                                        DoctorStatus::Ok,
                                        format!(
                                            "transport=unix endpoint={ep} socket_present=true mode=0600 allow_live_write={} effective_write={effective_write} (DOC-013)",
                                            uno.allow_live_write
                                        ),
                                        None,
                                    )
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                let _ = meta;
                                (
                                    DoctorStatus::Warn,
                                    format!(
                                        "transport=unix endpoint={ep} unsupported on non-Unix host (DOC-013)"
                                    ),
                                    Some("use loopback HTTP on Windows".to_owned()),
                                )
                            }
                        }
                    };
                    report.push(DoctorCheckEntry {
                        id: check_id,
                        status,
                        message: msg,
                        fix,
                    });
                } else {
                    report.push(DoctorCheckEntry {
                        id: check_id,
                        status: if uno.allow_loopback_http {
                            DoctorStatus::Ok
                        } else {
                            DoctorStatus::Fail
                        },
                        message: format!(
                            "transport=loopback_http endpoint={ep} allow_loopback_http={} allow_live_write={} effective_write={effective_write} (DOC-013)",
                            uno.allow_loopback_http, uno.allow_live_write
                        ),
                        fix: if uno.allow_loopback_http {
                            None
                        } else {
                            Some("set `allow_loopback_http = true` for loopback HTTP UNO endpoints".to_owned())
                        },
                    });
                }
            }
        }

        if let Some(ref media) = branch.media {
            let ws = resolve_doctor_path(base_dir, &media.workspace_dir);
            let _ = check_m22_dir_readable(
                report,
                format!("branches.{}.media.workspace_dir", branch.id),
                "media workspace_dir",
                &ws,
                "create the media workspace directory or adjust `[branches.media].workspace_dir`",
            );
            for (label, bin_opt) in [
                ("ffmpeg_bin", media.ffmpeg_bin.as_deref()),
                ("ffprobe_bin", media.ffprobe_bin.as_deref()),
                ("remotion_bin", media.remotion_bin.as_deref()),
            ] {
                match bin_opt {
                    None => report.push(DoctorCheckEntry {
                        id: format!("branches.{}.media.{label}", branch.id),
                        status: DoctorStatus::Ok,
                        message: format!(
                            "{label} unset (operations invoking it return GAP_UNSUPPORTED_FEATURE; MED-007)"
                        ),
                        fix: None,
                    }),
                    Some(bin) if Path::new(bin).is_file() => report.push(DoctorCheckEntry {
                        id: format!("branches.{}.media.{label}", branch.id),
                        status: DoctorStatus::Ok,
                        message: format!("{label} `{bin}` present"),
                        fix: None,
                    }),
                    Some(bin) => report.push(DoctorCheckEntry {
                        id: format!("branches.{}.media.{label}", branch.id),
                        status: DoctorStatus::Warn,
                        message: format!(
                            "{label} `{bin}` not found; dependent operations return GAP_UNSUPPORTED_FEATURE (MED-007)"
                        ),
                        fix: Some(format!("install `{label}` or unset it in `[branches.media]`")),
                    }),
                }
            }
            if media.require_approval_above_micros > media.max_cost_micros {
                report.push(DoctorCheckEntry {
                    id: format!("branches.{}.media.cost_cap", branch.id),
                    status: DoctorStatus::Fail,
                    message: format!(
                        "require_approval_above_micros ({}) exceeds max_cost_micros ({}) (MED-005)",
                        media.require_approval_above_micros, media.max_cost_micros
                    ),
                    fix: Some("set `require_approval_above_micros <= max_cost_micros`".to_owned()),
                });
            } else {
                report.push(DoctorCheckEntry {
                    id: format!("branches.{}.media.cost_cap", branch.id),
                    status: DoctorStatus::Ok,
                    message: format!(
                        "max_cost_micros={} require_approval_above_micros={}",
                        media.max_cost_micros, media.require_approval_above_micros
                    ),
                    fix: None,
                });
            }
            if !media.providers.is_empty() {
                let mut https_count = 0usize;
                let mut loopback_count = 0usize;
                let mut auth_count = 0usize;
                for prov in &media.providers {
                    if prov.endpoint.len() >= 8
                        && prov.endpoint[..8].eq_ignore_ascii_case("https://")
                    {
                        https_count += 1;
                    } else {
                        loopback_count += 1;
                    }
                    if prov.auth.secret.is_some() {
                        auth_count += 1;
                    }
                }
                report.push(DoctorCheckEntry {
                    id: format!("branches.{}.media.providers", branch.id),
                    status: DoctorStatus::Ok,
                    message: format!(
                        "count={} https={} loopback={} authenticated={} (MED-009, MED-010)",
                        media.providers.len(),
                        https_count,
                        loopback_count,
                        auth_count
                    ),
                    fix: None,
                });
            }
        }
    }

    let a2a = &cfg.a2a;
    let effective_fleet = a2a.effective_fleet_introspection_enabled();
    let fi = &a2a.fleet_introspection;
    if fi.max_trust_tier == TrustTier::T2 {
        report.push(DoctorCheckEntry {
            id: "a2a.fleet_introspection".to_owned(),
            status: DoctorStatus::Fail,
            message: "max_trust_tier must be T0 or T1 (T2 is forbidden, PROF-006)".to_owned(),
            fix: Some("set `a2a.fleet_introspection.max_trust_tier = \"T1\"`".to_owned()),
        });
    } else if effective_fleet && !fi.require_mtls_or_ipc {
        report.push(DoctorCheckEntry {
            id: "a2a.fleet_introspection".to_owned(),
            status: DoctorStatus::Warn,
            message: format!(
                "runtime_profile={} enabled=true require_mtls_or_ipc=false (fleet endpoint exposed without mTLS/IPC gate; PROF-005)",
                a2a_profile_label(a2a.runtime_profile)
            ),
            fix: Some("set `a2a.fleet_introspection.require_mtls_or_ipc = true`".to_owned()),
        });
    } else if a2a.runtime_profile == A2aRuntimeProfile::Lite && fi.enabled {
        report.push(DoctorCheckEntry {
            id: "a2a.fleet_introspection".to_owned(),
            status: DoctorStatus::Warn,
            message: "runtime_profile=lite forces fleet_introspection inactive even though enabled=true (PROF-001)"
                .to_owned(),
            fix: Some("set `a2a.runtime_profile = \"enterprise\"` to activate, or `enabled = false`".to_owned()),
        });
    } else {
        report.push(DoctorCheckEntry {
            id: "a2a.fleet_introspection".to_owned(),
            status: DoctorStatus::Ok,
            message: format!(
                "runtime_profile={} effective_enabled={} require_mtls_or_ipc={} max_trust_tier={:?} max_entries={}",
                a2a_profile_label(a2a.runtime_profile),
                effective_fleet,
                fi.require_mtls_or_ipc,
                fi.max_trust_tier,
                fi.max_entries
            ),
            fix: None,
        });
    }
}

/// Exhaustively enumerates every configured [`SecretRef`] in `cfg` (`SEC-040`, `INV-15`).
pub(crate) fn collect_all_secret_refs<'a>(cfg: &'a GapConfig) -> Vec<(String, &'a SecretRef)> {
    let mut refs: Vec<(String, &'a SecretRef)> = Vec::new();
    let mut push = |name: String, opt: &'a Option<SecretRef>| {
        if let Some(sec) = opt.as_ref() {
            refs.push((name, sec));
        }
    };
    push(
        "server.tls_cert_secret".to_owned(),
        &cfg.server.tls_cert_secret,
    );
    push(
        "server.tls_key_secret".to_owned(),
        &cfg.server.tls_key_secret,
    );
    push(
        "audit.signing_key_secret".to_owned(),
        &cfg.audit.signing_key_secret,
    );
    push(
        "security.approval_signing_key_secret".to_owned(),
        &cfg.security.approval_signing_key_secret,
    );
    push(
        "auth.introspection_client_secret".to_owned(),
        &cfg.auth.introspection_client_secret,
    );
    push(
        "telemetry.otlp_auth_header_secret".to_owned(),
        &cfg.telemetry.otlp_auth_header_secret,
    );
    push(
        "ingest.enricher.api_key_secret".to_owned(),
        &cfg.ingest.enricher.api_key_secret,
    );
    push(
        "ingest.enricher.tls_ca_secret".to_owned(),
        &cfg.ingest.enricher.tls_ca_secret,
    );
    push(
        "ingest.enricher.tls_client_cert_secret".to_owned(),
        &cfg.ingest.enricher.tls_client_cert_secret,
    );
    push(
        "ingest.enricher.tls_client_key_secret".to_owned(),
        &cfg.ingest.enricher.tls_client_key_secret,
    );
    push(
        "embeddings.api_key_secret".to_owned(),
        &cfg.embeddings.api_key_secret,
    );
    push(
        "router.api_key_secret".to_owned(),
        &cfg.router.api_key_secret,
    );
    push("router.tls_ca_secret".to_owned(), &cfg.router.tls_ca_secret);
    push(
        "federation.mtls.ca_cert_secret".to_owned(),
        &cfg.federation.mtls.ca_cert_secret,
    );
    push(
        "federation.mtls.cert_secret".to_owned(),
        &cfg.federation.mtls.cert_secret,
    );
    push(
        "federation.mtls.key_secret".to_owned(),
        &cfg.federation.mtls.key_secret,
    );
    push(
        "federation.token_exchange.client_secret".to_owned(),
        &cfg.federation.token_exchange.client_secret,
    );

    for branch in &cfg.branches {
        let bid = &branch.id;
        if let Some(ref openapi) = branch.openapi {
            push(
                format!("branches.{bid}.openapi.auth.secret"),
                &openapi.auth.secret,
            );
        }
        if let Some(ref mcp) = branch.mcp {
            push(format!("branches.{bid}.mcp.auth.secret"), &mcp.auth.secret);
        }
        if let Some(ref vector) = branch.vector {
            push(
                format!("branches.{bid}.vector.auth.secret"),
                &vector.auth.secret,
            );
            push(
                format!("branches.{bid}.vector.tls_ca_secret"),
                &vector.tls_ca_secret,
            );
            push(
                format!("branches.{bid}.vector.tls_cert_secret"),
                &vector.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.vector.tls_key_secret"),
                &vector.tls_key_secret,
            );
        }
        if let Some(ref a2a) = branch.a2a {
            push(format!("branches.{bid}.a2a.auth.secret"), &a2a.auth.secret);
            push(
                format!("branches.{bid}.a2a.ca_cert_secret"),
                &a2a.ca_cert_secret,
            );
            push(
                format!("branches.{bid}.a2a.tls_cert_secret"),
                &a2a.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.a2a.tls_key_secret"),
                &a2a.tls_key_secret,
            );
        }
        if let Some(ref peer) = branch.peer {
            push(
                format!("branches.{bid}.peer.tls_ca_secret"),
                &peer.tls_ca_secret,
            );
            push(
                format!("branches.{bid}.peer.tls_cert_secret"),
                &peer.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.peer.tls_key_secret"),
                &peer.tls_key_secret,
            );
        }
        if let Some(ref gql) = branch.graphql {
            push(
                format!("branches.{bid}.graphql.auth.secret"),
                &gql.auth.secret,
            );
            push(
                format!("branches.{bid}.graphql.tls_ca_secret"),
                &gql.tls_ca_secret,
            );
            push(
                format!("branches.{bid}.graphql.tls_cert_secret"),
                &gql.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.graphql.tls_key_secret"),
                &gql.tls_key_secret,
            );
        }
        if let Some(ref sql) = branch.sql {
            push(
                format!("branches.{bid}.sql.password_secret"),
                &sql.password_secret,
            );
        }
        if let Some(ref grpc) = branch.grpc {
            push(
                format!("branches.{bid}.grpc.auth.secret"),
                &grpc.auth.secret,
            );
        }
        if let Some(ref cli) = branch.cli {
            push(
                format!("branches.{bid}.cli.gateway_auth_secret"),
                &cli.gateway_auth_secret,
            );
        }
        if let Some(ref ndc) = branch.ndc {
            push(format!("branches.{bid}.ndc.auth.secret"), &ndc.auth.secret);
            push(
                format!("branches.{bid}.ndc.tls_ca_secret"),
                &ndc.tls_ca_secret,
            );
            push(
                format!("branches.{bid}.ndc.tls_cert_secret"),
                &ndc.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.ndc.tls_key_secret"),
                &ndc.tls_key_secret,
            );
        }
        if let Some(ref olap) = branch.olap {
            push(
                format!("branches.{bid}.olap.auth.secret"),
                &olap.auth.secret,
            );
            push(
                format!("branches.{bid}.olap.tls_ca_secret"),
                &olap.tls_ca_secret,
            );
            push(
                format!("branches.{bid}.olap.tls_cert_secret"),
                &olap.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.olap.tls_key_secret"),
                &olap.tls_key_secret,
            );
        }
        if let Some(ref surreal) = branch.surreal {
            push(
                format!("branches.{bid}.surreal.auth.username_secret"),
                &surreal.auth.username_secret,
            );
            push(
                format!("branches.{bid}.surreal.auth.secret"),
                &surreal.auth.secret,
            );
            push(
                format!("branches.{bid}.surreal.tls_ca_secret"),
                &surreal.tls_ca_secret,
            );
            push(
                format!("branches.{bid}.surreal.tls_cert_secret"),
                &surreal.tls_cert_secret,
            );
            push(
                format!("branches.{bid}.surreal.tls_key_secret"),
                &surreal.tls_key_secret,
            );
        }
        if let Some(ref media) = branch.media {
            for (idx, prov) in media.providers.iter().enumerate() {
                push(
                    format!("branches.{bid}.media.providers[{idx}].auth.secret"),
                    &prov.auth.secret,
                );
                push(
                    format!("branches.{bid}.media.providers[{idx}].tls_ca_secret"),
                    &prov.tls_ca_secret,
                );
                push(
                    format!("branches.{bid}.media.providers[{idx}].tls_cert_secret"),
                    &prov.tls_cert_secret,
                );
                push(
                    format!("branches.{bid}.media.providers[{idx}].tls_key_secret"),
                    &prov.tls_key_secret,
                );
            }
        }
    }
    for branch in &cfg.branches {
        if let Some(ref docs) = branch.docs
            && let Some(ref uno) = docs.uno_bridge
        {
            refs.push((
                format!("branches.{}.docs.uno_bridge.auth_secret", branch.id),
                &uno.auth_secret,
            ));
        }
    }
    refs
}

fn check_transport_tls_and_db_posture(
    report: &mut DoctorReport,
    config_path: &Path,
    cfg: &GapConfig,
) {
    let has_cert = cfg.server.tls_cert_secret.is_some();
    let has_key = cfg.server.tls_key_secret.is_some();
    if cfg.server.http3_listen.is_some() && !(has_cert && has_key) {
        let status = if cfg.profile == Profile::Prod {
            DoctorStatus::Fail
        } else {
            DoctorStatus::Warn
        };
        report.push(DoctorCheckEntry {
            id: "server.tls".to_owned(),
            status,
            message: "`server.http3_listen` is set without both `server.tls_cert_secret` and `server.tls_key_secret` (OPS-005)".to_owned(),
            fix: Some("configure both `server.tls_cert_secret` and `server.tls_key_secret`".to_owned()),
        });
    } else if has_cert != has_key {
        report.push(DoctorCheckEntry {
            id: "server.tls".to_owned(),
            status: DoctorStatus::Fail,
            message: "incomplete TCP TLS config: specify both `server.tls_cert_secret` and `server.tls_key_secret`".to_owned(),
            fix: Some("configure both TLS cert and key secrets".to_owned()),
        });
    } else if has_cert && has_key {
        report.push(DoctorCheckEntry {
            id: "server.tls".to_owned(),
            status: DoctorStatus::Ok,
            message: "TLS cert and key secrets configured for TCP/HTTP3 listeners".to_owned(),
            fix: None,
        });
    }

    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let raw_db = Path::new(&cfg.storage.sqlite_path);
    let db_path = if raw_db.is_absolute() {
        raw_db.to_path_buf()
    } else {
        base_dir.join(raw_db)
    };
    if let Ok(meta) = fs::symlink_metadata(&db_path) {
        if meta.file_type().is_symlink() {
            report.push(DoctorCheckEntry {
                id: "storage.sqlite_permissions".to_owned(),
                status: DoctorStatus::Fail,
                message: format!("SQLite DB `{}` is a symlink", db_path.display()),
                fix: Some("replace symlink with a regular 0600 SQLite database file".to_owned()),
            });
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    report.push(DoctorCheckEntry {
                        id: "storage.sqlite_permissions".to_owned(),
                        status: if cfg.profile == Profile::Prod {
                            DoctorStatus::Fail
                        } else {
                            DoctorStatus::Warn
                        },
                        message: format!(
                            "SQLite DB `{}` permissions are {mode:#05o}; expected 0600 or stricter (SEC-040)",
                            db_path.display()
                        ),
                        fix: Some(format!("run `chmod 0600 {}`", db_path.display())),
                    });
                } else {
                    report.push(DoctorCheckEntry {
                        id: "storage.sqlite_permissions".to_owned(),
                        status: DoctorStatus::Ok,
                        message: format!(
                            "SQLite DB `{}` permissions are strict ({mode:#05o})",
                            db_path.display()
                        ),
                        fix: None,
                    });
                }
            }
        }
    }
}

fn check_vault_posture(report: &mut DoctorReport, cfg: &GapConfig) {
    let refs = collect_all_secret_refs(cfg);

    if refs.is_empty() {
        report.push(DoctorCheckEntry {
            id: "security.vault".to_owned(),
            status: DoctorStatus::Ok,
            message: "no external secret references configured; inline secrets absent (INV-15)"
                .to_owned(),
            fix: None,
        });
        return;
    }

    let is_prod = cfg.profile == Profile::Prod;
    for (field_name, secret_ref) in refs {
        match secret_ref {
            SecretRef::Env { var } => match std::env::var_os(var) {
                Some(val) if !val.is_empty() => report.push(DoctorCheckEntry {
                    id: format!("security.vault.{field_name}"),
                    status: DoctorStatus::Ok,
                    message: format!("env secret `{var}` is present (value redacted)"),
                    fix: None,
                }),
                _ => report.push(DoctorCheckEntry {
                    id: format!("security.vault.{field_name}"),
                    status: if is_prod {
                        DoctorStatus::Fail
                    } else {
                        DoctorStatus::Warn
                    },
                    message: format!("env secret `{var}` is unset or empty"),
                    fix: Some(format!("export `{var}` in runtime environment")),
                }),
            },
            SecretRef::File { path } => match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if !meta.file_type().is_file() {
                        report.push(DoctorCheckEntry {
                            id: format!("security.vault.{field_name}"),
                            status: DoctorStatus::Fail,
                            message: format!("file secret `{path}` is not a regular file"),
                            fix: Some("point file:// secret to a regular 0600 file".to_owned()),
                        });
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = meta.permissions().mode() & 0o777;
                        if mode & 0o077 != 0 {
                            report.push(DoctorCheckEntry {
                                id: format!("security.vault.{field_name}"),
                                status: DoctorStatus::Fail,
                                message: format!(
                                    "file secret `{path}` permissions are {mode:#05o}; expected 0600 (SEC-040)"
                                ),
                                fix: Some(format!("run `chmod 0600 {path}`")),
                            });
                            continue;
                        }
                    }
                    report.push(DoctorCheckEntry {
                        id: format!("security.vault.{field_name}"),
                        status: DoctorStatus::Ok,
                        message: format!("file secret `{path}` exists with strict permissions"),
                        fix: None,
                    });
                }
                Err(err) => report.push(DoctorCheckEntry {
                    id: format!("security.vault.{field_name}"),
                    status: DoctorStatus::Fail,
                    message: format!("file secret `{path}` unreadable: {err}"),
                    fix: Some(format!("create `0600` secret file at `{path}`")),
                }),
            },
            SecretRef::Vault { provider, name } => report.push(DoctorCheckEntry {
                id: format!("security.vault.{field_name}"),
                status: DoctorStatus::Ok,
                message: format!(
                    "external vault reference `secret://{provider}/{name}` structurally valid (resolved at connection time)"
                ),
                fix: None,
            }),
        }
    }
}

fn check_policy_dir(report: &mut DoctorReport, config_path: &Path, cfg: &GapConfig) {
    let base_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let policy_dir = base_dir.join(&cfg.security.policy_dir);
    let schema_file = policy_dir.join("schema.cedarschema");

    if schema_file.is_file() {
        let mut policy_sources = Vec::new();
        if let Ok(entries) = fs::read_dir(&policy_dir) {
            let mut paths: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "cedar"))
                .collect();
            paths.sort();
            for p in paths {
                match fs::read_to_string(&p) {
                    Ok(content) => policy_sources.push(content),
                    Err(err) => {
                        report.push(DoctorCheckEntry {
                            id: "security.policy".to_owned(),
                            status: DoctorStatus::Fail,
                            message: format!("failed reading policy `{}`: {err}", p.display()),
                            fix: Some("ensure all `.cedar` files are readable UTF-8".to_owned()),
                        });
                        return;
                    }
                }
            }
        }
        let schema_src = match fs::read_to_string(&schema_file) {
            Ok(s) => s,
            Err(err) => {
                report.push(DoctorCheckEntry {
                    id: "security.policy".to_owned(),
                    status: DoctorStatus::Fail,
                    message: format!(
                        "failed reading policy schema `{}`: {err}",
                        schema_file.display()
                    ),
                    fix: Some("fix schema file permissions/encoding".to_owned()),
                });
                return;
            }
        };
        let refs: Vec<&str> = policy_sources.iter().map(String::as_str).collect();
        match CompiledPolicySet::compile(&schema_src, &refs) {
            Ok(compiled) => report.push(DoctorCheckEntry {
                id: "security.policy".to_owned(),
                status: DoctorStatus::Ok,
                message: format!(
                    "compiled {} Cedar policies (version {}...)",
                    compiled.policy_count(),
                    &compiled.policy_version_hex()[..12]
                ),
                fix: None,
            }),
            Err(err) => report.push(DoctorCheckEntry {
                id: "security.policy".to_owned(),
                status: DoctorStatus::Fail,
                message: format!("Cedar policy compilation failed: {err}"),
                fix: Some("validate `.cedar` syntax and schema conformance".to_owned()),
            }),
        }
    } else {
        match CompiledPolicySet::default_builtin() {
            Ok(compiled) => report.push(DoctorCheckEntry {
                id: "security.policy".to_owned(),
                status: DoctorStatus::Ok,
                message: format!(
                    "built-in fail-closed Cedar policy set active ({} policies, version {}...)",
                    compiled.policy_count(),
                    &compiled.policy_version_hex()[..12]
                ),
                fix: None,
            }),
            Err(err) => report.push(DoctorCheckEntry {
                id: "security.policy".to_owned(),
                status: DoctorStatus::Fail,
                message: format!("built-in Cedar policy set failed: {err}"),
                fix: Some("inspect gap-sec default policy definitions".to_owned()),
            }),
        }
    }
}

fn check_models(report: &mut DoctorReport, opts: &DoctorOptions) {
    let manifest_path = match &opts.models_manifest {
        Some(p) => p.clone(),
        None => {
            let default_manifest = PathBuf::from("models/manifest.toml");
            if !default_manifest.is_file() {
                report.push(DoctorCheckEntry {
                    id: "models.s1".to_owned(),
                    status: DoctorStatus::Skip,
                    message: "no models/manifest.toml at default path; S1 routing uses baseline"
                        .to_owned(),
                    fix: None,
                });
                return;
            }
            default_manifest
        }
    };

    let manifest = match ModelManifest::load_from_path(&manifest_path) {
        Ok(m) => m,
        Err(err) => {
            report.push(DoctorCheckEntry {
                id: "models.s1".to_owned(),
                status: DoctorStatus::Fail,
                message: format!(
                    "invalid model manifest `{}`: {err}",
                    manifest_path.display()
                ),
                fix: Some("fix TOML fields in models/manifest.toml".to_owned()),
            });
            return;
        }
    };

    let cache_dir = opts
        .models_cache
        .clone()
        .unwrap_or_else(|| PathBuf::from(".gap/models"));
    let manager = ModelManager::new(manifest.clone(), cache_dir, true);
    match manager.verify_all() {
        Ok(paths) => report.push(DoctorCheckEntry {
            id: "models.s1".to_owned(),
            status: DoctorStatus::Ok,
            message: format!(
                "all {} model artifacts verified against pinned sha256",
                paths.len()
            ),
            fix: None,
        }),
        Err(err) => {
            let msg = err.message().to_ascii_lowercase();
            let is_tamper = err.code() == gap_core::error::ErrorCode::ValidationError
                || msg.contains("sha256 mismatch")
                || msg.contains("size mismatch")
                || msg.contains("corrupt")
                || msg.contains("symlink");
            if is_tamper {
                report.push(DoctorCheckEntry {
                    id: "models.s1".to_owned(),
                    status: DoctorStatus::Fail,
                    message: format!(
                        "model artifact integrity/tamper verification failed (SEC-102): {err}"
                    ),
                    fix: Some(
                        "delete tampered cached artifact and re-pull verified weights via `gap models pull`"
                            .to_owned(),
                    ),
                });
            } else {
                report.push(DoctorCheckEntry {
                    id: "models.s1".to_owned(),
                    status: DoctorStatus::Warn,
                    message: format!(
                        "model cache incomplete offline ({}); runtime will degrade safely to router baseline (RTE-044): {err}",
                        manifest.entries().len()
                    ),
                    fix: Some(
                        "run `gap models pull` in an online environment to populate cache"
                            .to_owned(),
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // spec: RTE-049, RTE-051
    #[test]
    fn check_s1_router_validates_pqc_tls_mode_and_local_providers() {
        let mut cfg = GapConfig::default();
        let cfg_path = PathBuf::from("gap.toml");

        let mut rep_disabled = DoctorReport::new(&cfg_path);
        check_s1_router(&mut rep_disabled, &cfg_path, &cfg);
        assert_eq!(rep_disabled.fail_count, 0);
        assert_eq!(rep_disabled.checks[0].id, "s1.router");
        assert_eq!(rep_disabled.checks[0].status, DoctorStatus::Ok);

        cfg.router.provider = RouterProviderConfig::GeminiDecisions;
        cfg.router.endpoint = Some("https://generativelanguage.googleapis.com".to_owned());
        cfg.router.pqc_tls_mode = "unsupported_pqc".to_owned();
        let mut rep_bad_pqc = DoctorReport::new(&cfg_path);
        check_s1_router(&mut rep_bad_pqc, &cfg_path, &cfg);
        assert_eq!(rep_bad_pqc.fail_count, 1);
        assert_eq!(rep_bad_pqc.checks[0].status, DoctorStatus::Fail);
        assert!(rep_bad_pqc.checks[0].message.contains("pqc_tls_mode"));
    }

    // spec: OPT-006, OPT-007, OPT-016
    #[test]
    fn check_adaptive_engine_reports_hw_profile_flags_and_rejects_invalid_bounds() {
        let mut cfg = GapConfig::default();
        let cfg_path = PathBuf::from("gap.toml");

        let mut ok_report = DoctorReport::new(&cfg_path);
        check_adaptive_engine(&mut ok_report, &cfg);
        assert_eq!(ok_report.fail_count, 0);
        assert_eq!(ok_report.checks.len(), 1);
        let entry = &ok_report.checks[0];
        assert_eq!(entry.id, "engine.adaptive");
        assert_eq!(entry.status, DoctorStatus::Ok);
        for token in [
            "simd_tier=",
            "cache_line_bytes=",
            "logical_cores=",
            "recommended_hot_shards=",
            "recommended_bg_threads=",
            "bloom_semi_join=true",
            "idempotency_shield=true",
            "quantized_vector_mode=auto",
            "redactor_automaton=true",
            "cedar_bitset_eval=true",
            "slot_pool_ring=true",
            "unsafe_policy=forbid",
            "filter_self_test=ok",
        ] {
            assert!(
                entry.message.contains(token),
                "missing `{token}` in `{}`",
                entry.message
            );
        }

        cfg.engine.bloom_fpr = 0.99;
        let mut bad_fpr = DoctorReport::new(&cfg_path);
        check_adaptive_engine(&mut bad_fpr, &cfg);
        assert_eq!(bad_fpr.fail_count, 1);
        assert_eq!(bad_fpr.checks[0].status, DoctorStatus::Fail);
        assert!(bad_fpr.checks[0].message.contains("engine.bloom_fpr"));

        cfg.engine.bloom_fpr = 0.01;
        cfg.engine.max_bloom_bytes = 512;
        let mut bad_bytes = DoctorReport::new(&cfg_path);
        check_adaptive_engine(&mut bad_bytes, &cfg);
        assert_eq!(bad_bytes.fail_count, 1);
        assert!(
            bad_bytes.checks[0]
                .message
                .contains("engine.max_bloom_bytes")
        );

        cfg.engine.max_bloom_bytes = 262_144;
        cfg.engine.semi_join_selectivity_threshold = f64::NAN;
        let mut bad_sel = DoctorReport::new(&cfg_path);
        check_adaptive_engine(&mut bad_sel, &cfg);
        assert_eq!(bad_sel.fail_count, 1);
        assert!(
            bad_sel.checks[0]
                .message
                .contains("engine.semi_join_selectivity_threshold")
        );
    }

    // spec: KGR-002, KGR-010, LSP-001, LSP-003, DOC-005, DOC-008, MED-005, MED-007, PROF-001, PROF-005, PROF-006
    #[test]
    fn check_m22_branches_and_a2a_reports_diagnostics_and_flags_violations() {
        use gap_core::config::{
            BranchProtocol, BranchSpec, CodeBranchSpec, DocsBranchSpec, ExternalGrammarPluginSpec,
            LspBranchSpec, LspServerSpec, MediaBranchSpec,
        };
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let code_dir = dir.path().join("repo");
        let docs_dir = dir.path().join("vault");
        let media_dir = dir.path().join("media");
        std::fs::create_dir_all(&code_dir).unwrap();
        std::fs::create_dir_all(&docs_dir).unwrap();
        std::fs::create_dir_all(&media_dir).unwrap();
        let cfg_path = dir.path().join("gap.toml");

        let mut cfg = GapConfig {
            profile: Profile::Prod,
            ..GapConfig::default()
        };
        cfg.a2a.runtime_profile = A2aRuntimeProfile::Enterprise;
        cfg.a2a.fleet_introspection.enabled = true;
        cfg.a2a.fleet_introspection.require_mtls_or_ipc = false;

        let mk_branch = |id: &str, protocol: BranchProtocol| BranchSpec {
            id: gap_core::ids::BranchId::new(id).unwrap(),
            protocol,
            trust: None,
            uid: None,
            openapi: None,
            mcp: None,
            a2a: None,
            vector: None,
            peer: None,
            graphql: None,
            sql: None,
            grpc: None,
            cli: None,
            code: None,
            ndc: None,
            olap: None,
            surreal: None,
            browser: None,
            computer: None,
            lsp: None,
            docs: None,
            media: None,
        };

        let mut b_code = mk_branch("code_m22", BranchProtocol::Code);
        b_code.code = Some(CodeBranchSpec {
            repo_id: "repo".to_owned(),
            root_dir: "repo".to_owned(),
            scip_paths: Vec::new(),
            debounce_ms: None,
            index_on_startup: false,
            retrieval_mode: RetrievalMode::Vectorless,
            enabled_languages: vec!["rust".to_owned()],
            external_grammar_plugins: vec![ExternalGrammarPluginSpec {
                language: "zig".to_owned(),
                command: "/nonexistent/zig-grammar-plugin".to_owned(),
                sha256: "0".repeat(64),
                args: Vec::new(),
            }],
            wasm_grammar_plugins: vec![gap_core::config::WasmGrammarPluginSpec {
                language: "zig".to_owned(),
                module_path: "/nonexistent/zig.wasm".to_owned(),
                sha256: "0".repeat(64),
                max_fuel: 50_000,
                max_memory_bytes: 1_048_576,
                timeout_ms: None,
            }],
        });
        let mut b_lsp = mk_branch("lsp_m22", BranchProtocol::Lsp);
        b_lsp.lsp = Some(LspBranchSpec {
            root_dir: "repo".to_owned(),
            servers: vec![LspServerSpec {
                language: "rust".to_owned(),
                command: "/nonexistent/rust-analyzer".to_owned(),
                sha256: Some("0".repeat(64)),
                args: Vec::new(),
                idle_ttl_ms: None,
                request_timeout_ms: None,
                max_in_flight: None,
            }],
            allow_writes: false,
            allow_unpinned_dev: true,
            max_frame_bytes: None,
            idle_ttl_ms: None,
            request_timeout_ms: None,
        });
        let mut b_docs = mk_branch("docs_m22", BranchProtocol::Docs);
        b_docs.docs = Some(DocsBranchSpec {
            kind: DocsBranchKind::Obsidian,
            root_dir: "vault".to_owned(),
            retrieval_mode: RetrievalMode::Vectorless,
            allow_office_write: false,
            libreoffice_bin: Some("/nonexistent/soffice".to_owned()),
            libreoffice_sandbox: false,
            uno_bridge: Some(gap_core::config::LibreOfficeUnoConfigSpec {
                endpoint: "unix:///nonexistent/gap-uno.sock".to_owned(),
                auth_secret: "env://GAP_UNO_TEST_TOKEN".parse().unwrap(),
                allow_live_write: false,
                timeout_ms: Some(5_000),
                allow_loopback_http: false,
            }),
            denied_globs: vec!["Private/**".to_owned()],
            denied_tags: vec!["secret".to_owned()],
            max_file_bytes: None,
            max_zip_ratio: None,
        });
        let mut b_media = mk_branch("media_m22", BranchProtocol::Media);
        b_media.media = Some(MediaBranchSpec {
            workspace_dir: "media".to_owned(),
            ffmpeg_bin: Some("/nonexistent/ffmpeg".to_owned()),
            ffprobe_bin: None,
            remotion_bin: None,
            max_cost_micros: 100,
            require_approval_above_micros: 200,
            providers: vec![gap_core::config::MediaProviderSpec {
                id: "local-comfy".to_owned(),
                kind: gap_core::config::MediaProviderKind::Comfyui,
                endpoint: "http://127.0.0.1:8188".to_owned(),
                auth: gap_core::config::BranchAuthSpec::default(),
                allow_loopback: true,
                egress_allow: Vec::new(),
                timeout_ms: Some(5_000),
                poll_interval_ms: Some(250),
                max_poll_attempts: Some(10),
                cost_per_second_micros: 1_000,
                tls_ca_secret: None,
                tls_cert_secret: None,
                tls_key_secret: None,
            }],
        });
        cfg.branches = vec![b_code, b_lsp, b_docs, b_media];

        let mut report = DoctorReport::new(&cfg_path);
        check_m22_branches_and_a2a(&mut report, &cfg_path, &cfg);

        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.code_m22.code.plugin.zig"
                    && c.status == DoctorStatus::Fail)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.lsp_m22.lsp.pinning" && c.status == DoctorStatus::Fail)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.lsp_m22.lsp.server.rust"
                    && c.status == DoctorStatus::Warn
                    && c.message.contains("gap-ngc-code"))
        );
        assert!(report.checks.iter().any(
            |c| c.id == "branches.docs_m22.docs.libreoffice" && c.status == DoctorStatus::Fail
        ));
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.media_m22.media.cost_cap"
                    && c.status == DoctorStatus::Fail)
        );
        assert!(report.checks.iter().any(
            |c| c.id == "branches.media_m22.media.ffmpeg_bin" && c.status == DoctorStatus::Warn
        ));
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "a2a.fleet_introspection" && c.status == DoctorStatus::Warn)
        );
        // spec: KGR-015, DOC-013, MED-009
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.code_m22.code.wasm_plugin.zig"
                    && c.status == DoctorStatus::Fail)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.docs_m22.docs.uno_bridge"
                    && c.status == DoctorStatus::Warn)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "branches.media_m22.media.providers"
                    && c.status == DoctorStatus::Ok)
        );

        cfg.a2a.fleet_introspection.max_trust_tier = TrustTier::T2;
        let mut bad_a2a = DoctorReport::new(&cfg_path);
        check_m22_branches_and_a2a(&mut bad_a2a, &cfg_path, &cfg);
        assert!(
            bad_a2a
                .checks
                .iter()
                .any(|c| c.id == "a2a.fleet_introspection" && c.status == DoctorStatus::Fail)
        );
    }
}
