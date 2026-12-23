//! `gap doctor [--config gap.toml]` configuration and posture diagnostics (`OPS-044`, `OPS-001`,
//! `SEC-062`, `SEC-072`, `Brief §3.4`).

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use gap_core::config::{
    BranchProtocol, CuaIsolationMode, DEFAULT_CUA_DENIED_APPS, EmbeddingProviderKind, GapConfig,
    MAX_CUA_MAX_SCREENSHOT_BYTES, McpTransportKind, PeerTransportKind, Profile, SecretRef,
    has_forbidden_cua_scheme,
};
use gap_core::secret::SecretString;
use gap_core::snapshot::TrustTier;
use gap_core::transport_mode::{EndpointScheme, EndpointUri};
use gap_mcp::outbound::launch::{AllowedBinary, verify_binary};
use gap_models::{BGE_SMALL_EN_V15_DIM, BGE_SMALL_EN_V15_ID, resolve_profile_from_config};
use gap_sec::egress::{BlockedIpReason, Scheme, classify_blocked_ip, parse_target_url};
use gap_sec::vault::{VaultError, read_secret_file_strict};
use gap_server::embed_wiring::{
    embedding_provider_label, endpoint_is_statically_cloud, parse_embedding_local_cidrs,
    validate_embedding_tls_pem_mode,
};
use gap_server::enrich_wiring::resolve_system_ca_bundle_pem;
use gap_server::{EXIT_OK, EXIT_RUNTIME_ERROR, ServerFile};

/// Status of an individual `gap doctor` check (`Brief §3.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// Check passed (`[ok]`).
    Ok,
    /// Non-fatal posture warning (`[warn]`).
    Warn,
    /// Blocking check failure (`[fail]`; causes non-zero exit code).
    Fail,
    /// Check belongs to a later milestone (`[skipped]`).
    Skipped,
}

impl CheckStatus {
    const fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

fn emit_check(
    stdout: &mut dyn Write,
    fail_count: &mut usize,
    status: CheckStatus,
    name: &str,
    detail: &str,
    fix: Option<&str>,
) {
    if status == CheckStatus::Fail {
        *fail_count = fail_count.saturating_add(1);
    }
    match fix {
        Some(hint) => {
            let _ = writeln!(stdout, "[{}] {name}: {detail} (fix: {hint})", status.tag());
        }
        None => {
            let _ = writeln!(stdout, "[{}] {name}: {detail}", status.tag());
        }
    }
}

fn emit_m1_skipped(stdout: &mut dyn Write, fail_count: &mut usize) {
    for name in ["runtime.toolchain", "security.sandbox", "models.s1"] {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Skipped,
            name,
            "skipped (not available in M1)",
            None,
        );
    }
}

const fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Dev => "dev",
        Profile::Prod => "prod",
    }
}

fn resolve_base_dir(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn check_referenced_files(
    cfg: &GapConfig,
    base_dir: &Path,
    stdout: &mut dyn Write,
    fail_count: &mut usize,
) {
    let mut problems = Vec::new();

    for (idx, branch) in cfg.branches.iter().enumerate() {
        if branch.protocol == BranchProtocol::Openapi
            && let Some(oa) = branch.openapi.as_ref()
        {
            let full_path = base_dir.join(&oa.spec);
            match fs::metadata(&full_path) {
                Ok(meta) if meta.is_file() => match fs::read(&full_path) {
                    Ok(bytes) if !bytes.is_empty() => {}
                    Ok(_) => {
                        problems.push(format!(
                            "branches[{idx}].openapi.spec `{}` is empty",
                            oa.spec
                        ));
                    }
                    Err(err) => {
                        problems.push(format!(
                            "branches[{idx}].openapi.spec `{}` is unreadable ({err})",
                            oa.spec
                        ));
                    }
                },
                Ok(_) => {
                    problems.push(format!(
                        "branches[{idx}].openapi.spec `{}` is not a regular file",
                        oa.spec
                    ));
                }
                Err(err) => {
                    problems.push(format!(
                        "branches[{idx}].openapi.spec `{}` is missing or unreadable ({err})",
                        oa.spec
                    ));
                }
            }
        }
    }

    let file_secrets = crate::commands::doctor_full::collect_all_secret_refs(cfg);
    for (field, sec) in file_secrets {
        if let SecretRef::File { path } = sec {
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        problems.push(format!(
                            "{field} `{path}` must be a regular non-symlink file (SEC-040)"
                        ));
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        let mode = meta.permissions().mode() & 0o777;
                        if mode & 0o077 != 0 {
                            problems.push(format!(
                                "{field} `{path}` permissions are {mode:#05o}; require 0600 or stricter (SEC-040)"
                            ));
                            continue;
                        }
                    }
                    if let Err(err) = fs::File::open(path) {
                        problems.push(format!("{field} `{path}` is not readable ({err})"));
                    }
                }
                Err(err) => {
                    problems.push(format!("{field} `{path}` is missing ({err})"));
                }
            }
        }
    }

    if problems.is_empty() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "config.files",
            "all referenced branch files exist and are readable",
            None,
        );
    } else {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Fail,
            "config.files",
            &problems.join("; "),
            Some(
                "create or fix permissions on every referenced OpenAPI/secret file relative to gap.toml",
            ),
        );
    }
}

fn check_listen_addr(cfg: &GapConfig, stdout: &mut dyn Write, fail_count: &mut usize) {
    match cfg.server.listen.parse::<SocketAddr>() {
        Err(err) => {
            emit_check(
                stdout,
                fail_count,
                CheckStatus::Fail,
                "server.listen",
                &format!("invalid socket address `{}` ({err})", cfg.server.listen),
                Some("set [server].listen to `<ip>:<port>`, for example `127.0.0.1:8080`"),
            );
        }
        Ok(addr) if addr.ip().is_unspecified() && cfg.profile == Profile::Prod => {
            emit_check(
                stdout,
                fail_count,
                CheckStatus::Fail,
                "server.listen",
                &format!("wildcard bind address `{addr}` is forbidden in `prod`"),
                Some("bind [server].listen to a specific interface address or `127.0.0.1:8080`"),
            );
        }
        Ok(addr) if addr.ip().is_unspecified() => {
            emit_check(
                stdout,
                fail_count,
                CheckStatus::Warn,
                "server.listen",
                &format!("wildcard bind address `{addr}` exposes dev server beyond loopback"),
                Some("set [server].listen = \"127.0.0.1:8080\" for local development"),
            );
        }
        Ok(addr) => {
            emit_check(
                stdout,
                fail_count,
                CheckStatus::Ok,
                "server.listen",
                &format!("valid socket address {addr}"),
                None,
            );
        }
    }
}

fn check_api_keys(cfg: &GapConfig, stdout: &mut dyn Write, fail_count: &mut usize) {
    if cfg.profile == Profile::Prod && cfg.api_keys.is_empty() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Fail,
            "auth.api_keys",
            "profile = \"prod\" has no [[api_keys]] configured",
            Some("add at least one [[api_keys]] entry with a 64-hex blake3 `key_hash`"),
        );
    } else if cfg.api_keys.is_empty() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Warn,
            "auth.api_keys",
            "no [[api_keys]] configured in dev profile",
            Some("configure [[api_keys]] before switching to profile = \"prod\""),
        );
    } else {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "auth.api_keys",
            &format!("{} API key(s) configured", cfg.api_keys.len()),
            None,
        );
    }
}

fn check_t2_branches(cfg: &GapConfig, stdout: &mut dyn Write, fail_count: &mut usize) {
    let t2_ids: Vec<&str> = cfg
        .branches
        .iter()
        .filter(|b| b.trust_tier() == TrustTier::T2)
        .map(|b| b.id.as_str())
        .collect();
    if t2_ids.is_empty() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "branches.trust",
            "no T2 (untrusted) branches configured",
            None,
        );
    } else {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Warn,
            "branches.trust",
            &format!(
                "T2 (untrusted) branch(es) configured: {}",
                t2_ids.join(", ")
            ),
            Some(
                "T2 branches are hidden in prod and spotlighted in dev; promote to trust = \"T1\" only after review",
            ),
        );
    }
}

fn verify_stdio_peer_binary(
    label: &str,
    endpoint: &str,
    sha256: Option<&str>,
    args: &[String],
    failures: &mut Vec<String>,
) {
    let parsed = match EndpointUri::parse(endpoint) {
        Ok(uri)
            if matches!(uri.scheme(), EndpointScheme::Stdio | EndpointScheme::Exec)
                && uri.host().is_none() =>
        {
            uri
        }
        Ok(_) => {
            failures.push(format!(
                "{label}: stdio peer endpoint must use stdio:///abs/path or exec:///abs/path (FED-021)"
            ));
            return;
        }
        Err(err) => {
            failures.push(format!(
                "{label}: invalid stdio peer endpoint: {err} (FED-021)"
            ));
            return;
        }
    };
    let Some(abs_path) = parsed.path().filter(|p| p.starts_with('/')) else {
        failures.push(format!(
            "{label}: stdio peer endpoint missing absolute executable path (FED-021)"
        ));
        return;
    };
    let entry = AllowedBinary {
        path: PathBuf::from(abs_path),
        sha256: sha256.unwrap_or_default().to_owned(),
        args: args.to_vec(),
        env: Vec::new(),
    };
    if let Err(err) = verify_binary(&entry) {
        failures.push(format!("{label}: {err}"));
    }
}

fn check_stdio_mcp_branches(cfg: &GapConfig, stdout: &mut dyn Write, fail_count: &mut usize) {
    let mut stdio_count = 0_usize;
    let mut failures = Vec::new();

    for branch in &cfg.branches {
        match branch.protocol {
            BranchProtocol::Mcp => {
                let Some(mcp) = branch.mcp.as_ref() else {
                    continue;
                };
                if mcp.transport != McpTransportKind::Stdio {
                    continue;
                }
                stdio_count = stdio_count.saturating_add(1);

                if cfg.profile == Profile::Prod {
                    failures.push(format!(
                        "branch `{}` uses transport = \"stdio\" in prod (refused until WP-M6-09 sandbox)",
                        branch.id
                    ));
                    continue;
                }

                let cmd = mcp.command.clone().unwrap_or_default();
                let sha256 = mcp.sha256.clone().unwrap_or_default();
                let entry = AllowedBinary {
                    path: PathBuf::from(&cmd),
                    sha256,
                    args: mcp.args.clone(),
                    env: Vec::new(),
                };
                if let Err(err) = verify_binary(&entry) {
                    failures.push(format!("branch `{}`: {err}", branch.id));
                }
            }
            BranchProtocol::Peer => {
                let Some(peer) = branch.peer.as_ref() else {
                    continue;
                };
                if peer.transport != PeerTransportKind::Stdio {
                    continue;
                }
                stdio_count = stdio_count.saturating_add(1);
                verify_stdio_peer_binary(
                    &format!("branch `{}`", branch.id),
                    &peer.endpoint,
                    peer.sha256.as_deref(),
                    &peer.args,
                    &mut failures,
                );
            }
            _ => {}
        }
    }

    for peer in &cfg.federation.peers {
        if peer.transport != PeerTransportKind::Stdio {
            continue;
        }
        stdio_count = stdio_count.saturating_add(1);
        verify_stdio_peer_binary(
            &format!("federation peer `{}`", peer.id),
            &peer.endpoint,
            peer.sha256.as_deref(),
            &peer.args,
            &mut failures,
        );
    }

    if !failures.is_empty() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Fail,
            "branches.mcp_stdio",
            &failures.join("; "),
            Some(
                "ensure `branches.mcp.command` is an existing regular-file absolute path and `branches.mcp.sha256` matches its 64-hex sha256 digest",
            ),
        );
    } else if stdio_count == 0 {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "branches.mcp_stdio",
            "no stdio MCP branches configured",
            None,
        );
    } else {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "branches.mcp_stdio",
            &format!("verified {stdio_count} stdio MCP executable(s)"),
            None,
        );
    }
}

fn check_cua_branches(cfg: &GapConfig, stdout: &mut dyn Write, fail_count: &mut usize) {
    let mut cua_count = 0_usize;
    let mut failures = Vec::new();
    for branch in &cfg.branches {
        match branch.protocol {
            BranchProtocol::Browser => {
                cua_count = cua_count.saturating_add(1);
                if let Some(browser) = branch.browser.as_ref() {
                    if has_forbidden_cua_scheme(&browser.cdp_endpoint) {
                        failures.push(format!(
                            "branch `{}` uses a forbidden URL scheme in `cdp_endpoint` (CUA-003)",
                            branch.id
                        ));
                    }
                    if browser.max_screenshot_bytes == 0
                        || browser.max_screenshot_bytes > MAX_CUA_MAX_SCREENSHOT_BYTES
                    {
                        failures.push(format!(
                            "branch `{}` has invalid `max_screenshot_bytes` (CUA-007)",
                            branch.id
                        ));
                    }
                }
            }
            BranchProtocol::Computer => {
                cua_count = cua_count.saturating_add(1);
                if let Some(computer) = branch.computer.as_ref() {
                    if computer.allowed_apps.is_empty() {
                        failures.push(format!(
                            "branch `{}` has empty `allowed_apps` (CUA-008)",
                            branch.id
                        ));
                    }
                    for app in &computer.allowed_apps {
                        let norm = app
                            .trim()
                            .to_ascii_lowercase()
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or_default()
                            .trim_end_matches(".app")
                            .trim_end_matches(".exe")
                            .to_owned();
                        if DEFAULT_CUA_DENIED_APPS.contains(&norm.as_str()) {
                            failures.push(format!(
                                "branch `{}` allows denied secret-manager/shell app `{norm}` (CUA-008)",
                                branch.id
                            ));
                        }
                    }
                    if computer.isolation == CuaIsolationMode::LocalDesktop
                        && !computer.allow_local_desktop
                    {
                        failures.push(format!(
                            "branch `{}` sets `isolation = \"local_desktop\"` without `allow_local_desktop = true` (CUA-008)",
                            branch.id
                        ));
                    }
                    if cfg.profile == Profile::Prod
                        && (computer.isolation == CuaIsolationMode::LocalDesktop
                            || computer.allow_local_desktop)
                    {
                        failures.push(format!(
                            "branch `{}` enables `local_desktop` while `profile = \"prod\"` (CUA-008)",
                            branch.id
                        ));
                    }
                    if let Some(ep) = &computer.sandbox_endpoint
                        && has_forbidden_cua_scheme(ep)
                    {
                        failures.push(format!(
                            "branch `{}` uses a forbidden URL scheme in `sandbox_endpoint` (CUA-003)",
                            branch.id
                        ));
                    }
                    if computer.max_screenshot_bytes == 0
                        || computer.max_screenshot_bytes > MAX_CUA_MAX_SCREENSHOT_BYTES
                    {
                        failures.push(format!(
                            "branch `{}` has invalid `max_screenshot_bytes` (CUA-007)",
                            branch.id
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    if cua_count == 0 {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "branches.cua",
            "no browser/computer branches configured",
            None,
        );
    } else if failures.is_empty() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "branches.cua",
            &format!("{cua_count} browser/computer branch(es) pass isolation and scheme checks"),
            None,
        );
    } else {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Fail,
            "branches.cua",
            &failures.join("; "),
            Some(
                "use isolation = \"sandboxed\", non-empty allowed_apps without shells/secret managers, and ws/wss/http/https URLs (CUA-003, CUA-008, CUA-016)",
            ),
        );
    }
}

fn check_anti_recon_posture(cfg: &GapConfig, stdout: &mut dyn Write, fail_count: &mut usize) {
    if cfg.profile == Profile::Prod && cfg.effective_graphql_field_suggestions() {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Warn,
            "gateway.anti_recon",
            "profile = \"prod\" enables gateway.graphql_field_suggestions = true (exposes Did-you-mean schema hints, GQL-063)",
            Some(
                "unset `gateway.graphql_field_suggestions` or set `graphql_field_suggestions = false` in `prod`",
            ),
        );
    } else if cfg.profile == Profile::Prod && !cfg.gateway.graphql_disable_introspection {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "gateway.anti_recon",
            "field suggestions stripped in prod (`GQL-063`); caller-scoped introspection active (`GQL-062`)",
            None,
        );
    } else {
        emit_check(
            stdout,
            fail_count,
            CheckStatus::Ok,
            "gateway.anti_recon",
            "anti-harvesting posture aligned with deployment profile (`GQL-063`, `GQL-064`)",
            None,
        );
    }
}

fn resolve_embedding_doctor_secret(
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
                VaultError::NotFound { .. } => format!("`{field_path}` (`{path}`) does not exist"),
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

fn check_regular_non_empty_file(
    base_dir: &Path,
    raw: &Path,
    field: &str,
) -> Result<PathBuf, String> {
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    };
    match fs::metadata(&resolved) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => Ok(resolved),
        Ok(meta) if meta.is_file() => Err(format!("`{field}` (`{}`) is empty", resolved.display())),
        Ok(_) => Err(format!(
            "`{field}` (`{}`) is not a regular file",
            resolved.display()
        )),
        Err(err) => Err(format!(
            "`{field}` (`{}`) missing or unreadable ({err})",
            resolved.display()
        )),
    }
}

/// Evaluates `[embeddings]` preflight posture (`RTE-007`, `RTE-008`, `ING-039`, `SEC-041`,
/// `SEC-075`, `SEC-112`, `INV-15`, `INV-17`).
pub(crate) fn evaluate_embeddings_provider_check(
    cfg: &GapConfig,
    config_path: &Path,
    base_dir: &Path,
) -> (CheckStatus, String, Option<String>) {
    let emb = &cfg.embeddings;
    let provider_label = embedding_provider_label(emb.provider);
    if emb.provider == EmbeddingProviderKind::Disabled {
        return (
            CheckStatus::Ok,
            "provider=disabled (lexical BM25-only discovery; zero outbound embedding calls, INV-17)"
                .to_owned(),
            None,
        );
    }

    let profile = match resolve_profile_from_config(emb) {
        Ok(p) => p,
        Err(err) => {
            return (
                CheckStatus::Fail,
                format!("provider={provider_label} invalid model/dimension profile: {}", err.message()),
                Some(
                    "use a known preset model ID or set explicit `embeddings.dimension` (with `truncate_dimensions <= dimension`)"
                        .to_owned(),
                ),
            );
        }
    };

    if emb.provider == EmbeddingProviderKind::InProcess {
        match (&emb.weights_path, &emb.tokenizer_path) {
            (Some(w), Some(t)) => {
                if let Err(msg) =
                    check_regular_non_empty_file(base_dir, w, "embeddings.weights_path")
                {
                    return (
                        CheckStatus::Fail,
                        msg,
                        Some(
                            "point `embeddings.weights_path` to a readable `.safetensors` file"
                                .to_owned(),
                        ),
                    );
                }
                if let Err(msg) =
                    check_regular_non_empty_file(base_dir, t, "embeddings.tokenizer_path")
                {
                    return (
                        CheckStatus::Fail,
                        msg,
                        Some(
                            "point `embeddings.tokenizer_path` to a readable `tokenizer.json` file"
                                .to_owned(),
                        ),
                    );
                }
                return (
                    CheckStatus::Ok,
                    format!(
                        "provider=in_process mode=safetensors model={} dim={} (zero outbound network calls, RTE-007)",
                        profile.canonical_pin(),
                        profile.effective_dimension
                    ),
                    None,
                );
            }
            (Some(_), None) | (None, Some(_)) => {
                return (
                    CheckStatus::Fail,
                    "provider=in_process requires both `embeddings.weights_path` and `embeddings.tokenizer_path` together (RTE-007)"
                        .to_owned(),
                    Some("set both `weights_path` and `tokenizer_path`, or omit both for built-in `bge-small-en-v1.5`".to_owned()),
                );
            }
            (None, None) => {
                if profile.preset_id != Some(BGE_SMALL_EN_V15_ID)
                    || profile.raw_dimension != BGE_SMALL_EN_V15_DIM
                {
                    return (
                        CheckStatus::Fail,
                        format!(
                            "provider=in_process model `{}` requires `weights_path` and `tokenizer_path` (built-in offline mode supports only `{BGE_SMALL_EN_V15_ID}`)",
                            profile.model_id
                        ),
                        Some("configure `embeddings.weights_path` and `embeddings.tokenizer_path` or set `model = \"bge-small-en-v1.5\"`".to_owned()),
                    );
                }
                return (
                    CheckStatus::Ok,
                    format!(
                        "provider=in_process mode=builtin_bge model={} dim={} (deterministic offline, RTE-007)",
                        profile.canonical_pin(),
                        profile.effective_dimension
                    ),
                    None,
                );
            }
        }
    }

    let Some(endpoint) = emb
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            CheckStatus::Fail,
            format!("provider={provider_label} missing `embeddings.endpoint` (RTE-007, ING-039)"),
            Some("set `embeddings.endpoint` to an http:// (local) or https:// URL".to_owned()),
        );
    };
    let parsed = match parse_target_url(endpoint) {
        Ok(p) => p,
        Err(err) => {
            return (
                CheckStatus::Fail,
                format!("invalid `embeddings.endpoint` `{endpoint}`: {err}"),
                Some(
                    "use a valid http:// or https:// URL without userinfo or odd IP encodings"
                        .to_owned(),
                ),
            );
        }
    };
    let local_cidrs = match parse_embedding_local_cidrs(&emb.local_cidrs) {
        Ok(c) => c,
        Err(err) => {
            return (
                CheckStatus::Fail,
                err.to_string(),
                Some("restrict `embeddings.local_cidrs` to loopback/RFC1918/RFC4193/RFC6598 prefixes".to_owned()),
            );
        }
    };

    let mut is_cloud = false;
    let mut is_loopback = false;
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
            return (
                CheckStatus::Fail,
                format!(
                    "provider={provider_label} endpoint `{endpoint}` targets blocked SSRF range ({reason}, ING-039, SEC-075)"
                ),
                Some("target a trusted local or https:// provider endpoint".to_owned()),
            );
        }
        is_loopback = ip.is_loopback();
        if is_loopback || local_cidrs.iter().any(|c| c.contains(ip)) {
            "local"
        } else {
            is_cloud = true;
            "cloud"
        }
    } else if parsed.normalized_host == "localhost" {
        is_loopback = true;
        "local(localhost)"
    } else if parsed.blocked_internal_hostname {
        return (
            CheckStatus::Fail,
            format!(
                "provider={provider_label} endpoint `{endpoint}` targets blocked internal/metadata hostname (ING-039, SEC-075)"
            ),
            Some("use an explicit IP/hostname covered by `local_cidrs` or a public https:// endpoint".to_owned()),
        );
    } else if endpoint_is_statically_cloud(endpoint, &local_cidrs) {
        is_cloud = true;
        "cloud"
    } else {
        "dns-pinned(local_cidrs)"
    };

    if is_cloud && parsed.scheme == Scheme::Http {
        return (
            CheckStatus::Fail,
            format!(
                "cloud embedding endpoint `{endpoint}` uses cleartext http://; require https:// (ING-039)"
            ),
            Some("switch `embeddings.endpoint` to https://".to_owned()),
        );
    }
    if is_cloud && !emb.allow_cloud_embeddings {
        return (
            CheckStatus::Fail,
            format!(
                "cloud embedding endpoint `{endpoint}` blocked while `allow_cloud_embeddings = false` (ING-039)"
            ),
            Some(
                "set `embeddings.allow_cloud_embeddings = true` or use a local/in_process provider"
                    .to_owned(),
            ),
        );
    }
    if parsed.scheme == Scheme::Http && !is_loopback && !emb.allow_insecure_http {
        return (
            CheckStatus::Fail,
            format!(
                "non-loopback cleartext http:// endpoint `{endpoint}` requires `embeddings.allow_insecure_http = true` (ING-039)"
            ),
            Some(
                "use https:// or set `allow_insecure_http = true` for private `local_cidrs` only"
                    .to_owned(),
            ),
        );
    }
    if cfg.profile == Profile::Prod
        && (is_cloud || emb.allow_cloud_embeddings)
        && emb.api_key_secret.is_none()
    {
        return (
            CheckStatus::Fail,
            "profile = \"prod\" with cloud embeddings requires `embeddings.api_key_secret` (ING-039, INV-15)"
                .to_owned(),
            Some("set `embeddings.api_key_secret` to an `env://`, `file://`, or `secret://` reference".to_owned()),
        );
    }

    let secret_status = if let Some(ref sec_ref) = emb.api_key_secret {
        if let Err(reason) =
            resolve_embedding_doctor_secret(config_path, sec_ref, "embeddings.api_key_secret")
        {
            return (
                CheckStatus::Fail,
                reason,
                Some("configure the referenced environment variable, 0600 secret file, or vault entry".to_owned()),
            );
        }
        "configured(verified)"
    } else {
        "none"
    };

    let pqc_mode = emb.pqc_tls_mode.unwrap_or_default();
    let tls_note = if parsed.scheme == Scheme::Https {
        if let Some(ref ca_path) = emb.ca_cert_path {
            let resolved =
                match check_regular_non_empty_file(base_dir, ca_path, "embeddings.ca_cert_path") {
                    Ok(p) => p,
                    Err(msg) => {
                        return (
                        CheckStatus::Fail,
                        msg,
                        Some(
                            "set `embeddings.ca_cert_path` to a readable PEM CA certificate file"
                                .to_owned(),
                        ),
                    );
                    }
                };
            let pem_bytes = match fs::read(&resolved) {
                Ok(b) => b,
                Err(err) => {
                    return (
                        CheckStatus::Fail,
                        format!("failed reading `embeddings.ca_cert_path`: {err}"),
                        Some("fix file permissions on `embeddings.ca_cert_path`".to_owned()),
                    );
                }
            };
            if let Err(err) = validate_embedding_tls_pem_mode(&pem_bytes, false, pqc_mode) {
                return (
                    CheckStatus::Fail,
                    format!("invalid `embeddings.ca_cert_path` PEM: {err}"),
                    Some("supply valid PEM-encoded CA certificate(s)".to_owned()),
                );
            }
            "custom(ca_cert_path)"
        } else {
            let Some(bundle) = resolve_system_ca_bundle_pem() else {
                return (
                    CheckStatus::Fail,
                    "https:// embedding endpoint could not locate a readable system CA bundle and `ca_cert_path` is unset (ING-039)"
                        .to_owned(),
                    Some("set `embeddings.ca_cert_path` or `SSL_CERT_FILE`".to_owned()),
                );
            };
            if let Err(err) = validate_embedding_tls_pem_mode(&bundle, true, pqc_mode) {
                return (
                    CheckStatus::Fail,
                    format!("system CA bundle contains no valid WebPKI roots: {err}"),
                    Some("set `embeddings.ca_cert_path` to a valid PEM CA bundle".to_owned()),
                );
            }
            "system_ca_bundle"
        }
    } else {
        "none(cleartext)"
    };

    let (status, fix) = if emb.allow_insecure_http {
        (
            CheckStatus::Warn,
            Some("prefer https:// or keep endpoint strictly on loopback/local_cidrs".to_owned()),
        )
    } else {
        (CheckStatus::Ok, None)
    };
    (
        status,
        format!(
            "provider={provider_label} model={} dim={} endpoint={endpoint} locality={locality_label} allow_cloud_embeddings={} allow_insecure_http={} tls={tls_note} pqc_tls_mode={pqc_mode:?} secret={secret_status}",
            profile.canonical_pin(),
            profile.effective_dimension,
            emb.allow_cloud_embeddings,
            emb.allow_insecure_http
        ),
        fix,
    )
}

/// Runs `gap doctor` against `config_path`, emitting `[ok]`, `[warn]`, `[fail]`, and `[skipped]`
/// lines and returning `0` iff zero checks fail.
pub fn run_doctor(config_path: &Path, stdout: &mut dyn Write, _stderr: &mut dyn Write) -> i32 {
    let mut fail_count = 0_usize;

    let cfg = match GapConfig::load_from_path_with_process_env(config_path) {
        Ok(c) => {
            emit_check(
                stdout,
                &mut fail_count,
                CheckStatus::Ok,
                "config.parse",
                &format!(
                    "parsed {} (profile={})",
                    config_path.display(),
                    profile_label(c.profile)
                ),
                None,
            );
            c
        }
        Err(err) => {
            emit_check(
                stdout,
                &mut fail_count,
                CheckStatus::Fail,
                "config.parse",
                &err.to_string(),
                Some(&format!(
                    "fix the configuration error in `{}` and verify with `gap config check {}`",
                    config_path.display(),
                    config_path.display()
                )),
            );
            emit_m1_skipped(stdout, &mut fail_count);
            return EXIT_RUNTIME_ERROR;
        }
    };

    let base_dir = resolve_base_dir(config_path);
    check_referenced_files(&cfg, &base_dir, stdout, &mut fail_count);
    check_listen_addr(&cfg, stdout, &mut fail_count);
    check_api_keys(&cfg, stdout, &mut fail_count);
    check_t2_branches(&cfg, stdout, &mut fail_count);
    check_stdio_mcp_branches(&cfg, stdout, &mut fail_count);
    check_cua_branches(&cfg, stdout, &mut fail_count);
    check_anti_recon_posture(&cfg, stdout, &mut fail_count);
    let (emb_status, emb_detail, emb_fix) =
        evaluate_embeddings_provider_check(&cfg, config_path, &base_dir);
    emit_check(
        stdout,
        &mut fail_count,
        emb_status,
        "embeddings.provider",
        &emb_detail,
        emb_fix.as_deref(),
    );
    emit_m1_skipped(stdout, &mut fail_count);

    if fail_count == 0 {
        EXIT_OK
    } else {
        EXIT_RUNTIME_ERROR
    }
}
