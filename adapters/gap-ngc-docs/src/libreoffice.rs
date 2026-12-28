//! Optional Tier-2 external LibreOffice headless bridge and future `.oxt` UNO trait hook
//! (`DOC-005`, `SEC-070`).
//!
//! LibreOffice is NEVER bundled inside GAP. When `bin_path` is unset or absent, conversions and
//! recalculations return clean `GAP_UNSUPPORTED_FEATURE`. When enabled, invocations run inside a
//! per-job isolated `-env:UserInstallation=file://<tempdir>` with scrubbed environment, fixed
//! allow-listed arguments, hard wall-clock timeout, semaphore concurrency cap, and recycle tracking.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use gap_core::artifact::ArtifactRef;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::NgcResult;
use gap_sec::sandbox::{
    SandboxBackendKind, SandboxProfile, doctor_check, render_linux_bwrap_args,
    render_macos_seatbelt_profile,
};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::misc::DEFAULT_ARTIFACT_TTL_SECS;
use crate::security::{
    atomic_write_sibling, blake3_hex, ensure_canonical_inside, error_with_gap_code, forbidden,
    path_to_file_uri, read_file_bounded, unsupported_feature,
};

/// Allow-listed LibreOffice conversion output formats (`DOC-005`, `SEC-070`).
pub const ALLOWED_CONVERT_FORMATS: &[&str] =
    &["pdf", "png", "docx", "xlsx", "pptx", "odt", "ods", "odp"];

/// Default per-job wall-clock timeout for headless LibreOffice runs.
pub const DEFAULT_LIBREOFFICE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default concurrent headless LibreOffice worker slot cap.
pub const DEFAULT_LIBREOFFICE_MAX_JOBS: usize = 2;

/// Default job interval after which worker pool generation counter recycles.
pub const DEFAULT_LIBREOFFICE_RECYCLE_AFTER: u64 = 16;

/// Default stderr/stdout byte cap for diagnostic capture.
const MAX_STDIO_BYTES: usize = 64 * 1024;

static JOB_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct JobTempDir(PathBuf);

impl JobTempDir {
    fn create() -> NgcResult<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = JOB_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("gap-lo-job-{pid}-{seq}"));
            let created = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new().mode(0o700).create(&path)
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&path)
                }
            };
            match created {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("cannot create LibreOffice isolated tempdir: {err}"),
                    ));
                }
            }
        }
        Err(NgcErrorInfo::new(
            NgcErrorCode::Internal,
            "exhausted attempts creating LibreOffice isolated tempdir",
        ))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for JobTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Configuration for [`LibreOfficeBridge`] (`DOC-005`, `SEC-070`).
#[derive(Debug, Clone)]
pub struct LibreOfficeConfig {
    /// Absolute path to host `soffice` binary (`None` disables Tier-2 cleanly).
    pub bin_path: Option<PathBuf>,
    /// Enforce OS sandbox isolation (`sandbox-exec` / `bwrap`, mandatory in `prod`).
    pub sandbox_enabled: bool,
    /// When `true`, unsandboxed execution is always rejected (`SEC-070`).
    pub is_prod: bool,
    /// Explicit dev/test opt-in allowing unsandboxed invocation when `is_prod == false`.
    pub allow_unsandboxed_dev: bool,
    /// Per-job execution timeout.
    pub timeout: Duration,
    /// Maximum concurrent conversion jobs.
    pub max_concurrent_jobs: usize,
    /// Auto-recycle generation every N jobs.
    pub recycle_after_jobs: u64,
    /// Maximum output artifact size in bytes.
    pub max_output_bytes: u64,
}

impl Default for LibreOfficeConfig {
    fn default() -> Self {
        Self {
            bin_path: None,
            sandbox_enabled: true,
            is_prod: true,
            allow_unsandboxed_dev: false,
            timeout: DEFAULT_LIBREOFFICE_TIMEOUT,
            max_concurrent_jobs: DEFAULT_LIBREOFFICE_MAX_JOBS,
            recycle_after_jobs: DEFAULT_LIBREOFFICE_RECYCLE_AFTER,
            max_output_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Optional live desktop `.oxt` UNO bridge trait hook reserved for future interactive control.
pub trait LibreOfficeUnoBridge: Send + Sync {
    /// Returns whether a live UNO socket/extension bridge is currently connected.
    fn is_connected(&self) -> bool;

    /// Returns a human-readable capability description for diagnostics.
    fn description(&self) -> &'static str;
}

/// Default no-op UNO bridge returning `is_connected() == false`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableUnoBridge;

impl LibreOfficeUnoBridge for UnavailableUnoBridge {
    fn is_connected(&self) -> bool {
        false
    }

    fn description(&self) -> &'static str {
        "LibreOffice UNO .oxt bridge is not installed"
    }
}

/// Bounded headless LibreOffice worker wrapper (`DOC-005`, `SEC-070`).
#[derive(Debug, Clone)]
pub struct LibreOfficeBridge {
    config: LibreOfficeConfig,
    slots: Arc<Semaphore>,
    jobs_executed: Arc<AtomicU64>,
    recycle_count: Arc<AtomicU64>,
}

impl LibreOfficeBridge {
    /// Constructs a new [`LibreOfficeBridge`] enforcing concurrency bounds from `config`.
    #[must_use]
    pub fn new(config: LibreOfficeConfig) -> Self {
        let cap = config.max_concurrent_jobs.max(1);
        Self {
            config,
            slots: Arc::new(Semaphore::new(cap)),
            jobs_executed: Arc::new(AtomicU64::new(0)),
            recycle_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns total completed/attempted jobs executed by this bridge instance.
    #[must_use]
    pub fn jobs_executed(&self) -> u64 {
        self.jobs_executed.load(Ordering::Relaxed)
    }

    /// Returns how many times the pool generation recycled after `recycle_after_jobs` runs.
    #[must_use]
    pub fn recycle_count(&self) -> u64 {
        self.recycle_count.load(Ordering::Relaxed)
    }

    /// Detects whether the configured absolute `soffice` binary exists on the host.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.config
            .bin_path
            .as_ref()
            .is_some_and(|p| p.is_absolute() && p.is_file())
    }

    /// Converts an input document referenced by `input_path` to an allow-listed `target_format`,
    /// writing the resulting artifact atomically inside `output_dir` and returning its [`ArtifactRef`].
    ///
    /// # Errors
    ///
    /// Returns `GAP_UNSUPPORTED_FEATURE` when `soffice` is absent, `GAP_FORBIDDEN` when unsandboxed
    /// in production, `DeadlineExceeded` on timeout, or validation errors on disallowed formats.
    pub async fn convert(
        &self,
        input_path: &Path,
        target_format: &str,
        output_dir: &Path,
        trust_tier: TrustTier,
    ) -> NgcResult<ArtifactRef> {
        let fmt = normalize_target_format(target_format)?;
        self.run_soffice_job(input_path, &fmt, output_dir, trust_tier, "convert")
            .await
    }

    /// Recalculates formulas in a spreadsheet (`.xlsx`/`.ods`) via isolated headless LibreOffice
    /// and returns a new [`ArtifactRef`] containing the recalculated workbook.
    ///
    /// # Errors
    ///
    /// Returns `GAP_UNSUPPORTED_FEATURE` when `soffice` is absent, or typed sandbox/timeout errors.
    pub async fn recalculate(
        &self,
        input_path: &Path,
        output_dir: &Path,
        trust_tier: TrustTier,
    ) -> NgcResult<ArtifactRef> {
        let ext = input_path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "xlsx".to_owned());
        if !matches!(ext.as_str(), "xlsx" | "ods") {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("office_recalculate only supports xlsx/ods, got `{ext}`"),
            ));
        }
        self.run_soffice_job(input_path, &ext, output_dir, trust_tier, "recalc")
            .await
    }

    async fn run_soffice_job(
        &self,
        input_path: &Path,
        target_fmt: &str,
        output_dir: &Path,
        trust_tier: TrustTier,
        op_label: &str,
    ) -> NgcResult<ArtifactRef> {
        let bin = self.resolve_verified_bin()?;
        let use_os_sandbox = self.check_sandbox_policy()?;

        let _permit = self.slots.acquire().await.map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Unavailable, "LibreOffice worker pool closed")
        })?;

        let job_num = self.jobs_executed.fetch_add(1, Ordering::Relaxed) + 1;
        let recycle_after = self.config.recycle_after_jobs.max(1);
        if job_num.is_multiple_of(recycle_after) {
            self.recycle_count.fetch_add(1, Ordering::Relaxed);
        }

        // Fresh isolated UserInstallation & output directory per job (zero cross-job state leak).
        let job_tmp = JobTempDir::create()?;
        let profile_dir = job_tmp.path().join("profile");
        let work_out_dir = job_tmp.path().join("out");
        let staged_input_dir = job_tmp.path().join("in");
        fs::create_dir_all(&profile_dir)
            .and_then(|()| fs::create_dir_all(&work_out_dir))
            .and_then(|()| fs::create_dir_all(&staged_input_dir))
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    format!("cannot prepare LibreOffice job directories: {err}"),
                )
            })?;

        let in_name = input_path.file_name().ok_or_else(|| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "input path missing file name",
            )
        })?;
        let staged_input = staged_input_dir.join(in_name);
        fs::copy(input_path, &staged_input).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("cannot stage input document: {err}"),
            )
        })?;

        let user_install_uri = path_to_file_uri(&profile_dir);
        let lo_args = vec![
            "--headless".to_owned(),
            "--norestore".to_owned(),
            "--nodefault".to_owned(),
            "--nofirststartwizard".to_owned(),
            format!("-env:UserInstallation={user_install_uri}"),
            "--convert-to".to_owned(),
            target_fmt.to_owned(),
            "--outdir".to_owned(),
            work_out_dir.to_string_lossy().into_owned(),
            staged_input.to_string_lossy().into_owned(),
        ];

        let mut cmd = if use_os_sandbox {
            build_sandboxed_command(&bin, job_tmp.path(), &lo_args, trust_tier)?
        } else {
            let mut c = Command::new(&bin);
            c.args(&lo_args);
            c
        };
        cmd.current_dir(job_tmp.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &profile_dir)
            .env("TMPDIR", job_tmp.path())
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                format!("failed to spawn soffice: {err}"),
            )
        })?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let wait_fut = async {
            let out_fut = async {
                match stdout_pipe {
                    Some(p) => drain_capped(p, MAX_STDIO_BYTES).await,
                    None => Ok(Vec::new()),
                }
            };
            let err_fut = async {
                match stderr_pipe {
                    Some(p) => drain_capped(p, MAX_STDIO_BYTES).await,
                    None => Ok(Vec::new()),
                }
            };
            let (status_res, out_res, err_res) = tokio::join!(child.wait(), out_fut, err_fut);
            Ok::<_, std::io::Error>((status_res?, out_res?, err_res?))
        };

        let (status, _stdout_buf, stderr_buf) = tokio::time::timeout(self.config.timeout, wait_fut)
            .await
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    format!(
                        "LibreOffice {op_label} exceeded timeout {:?}",
                        self.config.timeout
                    ),
                )
            })?
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    format!("LibreOffice {op_label} wait error: {err}"),
                )
            })?;

        if !status.success() {
            let err_snip = String::from_utf8_lossy(&stderr_buf);
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("soffice exited with {status}: {}", err_snip.trim()),
            ));
        }

        // Locate generated output file inside isolated `work_out_dir`, rejecting symlinks.
        let stem = input_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "output".to_owned());
        let work_out_canon = fs::canonicalize(&work_out_dir).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("cannot canonicalize LibreOffice output directory: {err}"),
            )
        })?;
        let expected_out = work_out_dir.join(format!("{stem}.{target_fmt}"));
        let produced_path = match fs::symlink_metadata(&expected_out) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(forbidden(
                    "LibreOffice output must be a regular non-symlink file",
                ));
            }
            Ok(meta) if meta.file_type().is_file() => expected_out,
            _ => find_first_output_file(&work_out_dir, target_fmt)?,
        };
        let produced_meta = fs::symlink_metadata(&produced_path).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("cannot inspect LibreOffice output file: {err}"),
            )
        })?;
        if produced_meta.file_type().is_symlink() || !produced_meta.file_type().is_file() {
            return Err(forbidden(
                "LibreOffice output must be a regular non-symlink file",
            ));
        }
        let produced_canon = ensure_canonical_inside(&work_out_canon, &produced_path)?;

        let out_bytes = read_file_bounded(&produced_canon, self.config.max_output_bytes)?;
        let digest = blake3_hex(&out_bytes);
        let byte_size = u64::try_from(out_bytes.len()).unwrap_or(u64::MAX);

        fs::create_dir_all(output_dir).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("cannot create LibreOffice output dir: {err}"),
            )
        })?;
        let final_name = format!("{stem}-{}.{target_fmt}", &digest[..12]);
        let final_path = output_dir.join(final_name);
        atomic_write_sibling(&final_path, &out_bytes)?;

        let canonical_final = fs::canonicalize(&final_path).unwrap_or(final_path);
        Ok(ArtifactRef {
            artifact_id: format!("lo-{op_label}-{}", &digest[..12]),
            uri: path_to_file_uri(&canonical_final),
            mime_type: mime_for_office_format(target_fmt).to_owned(),
            byte_size,
            blake3_digest: digest,
            duration_ms: None,
            width: None,
            height: None,
            fps: None,
            ttl_secs: DEFAULT_ARTIFACT_TTL_SECS,
            trust_tier,
        })
    }

    fn resolve_verified_bin(&self) -> NgcResult<PathBuf> {
        let Some(ref bin) = self.config.bin_path else {
            return Err(unsupported_feature(
                "LibreOffice Tier-2 bridge is not configured (soffice absent)",
            ));
        };
        if !bin.is_absolute() {
            return Err(forbidden(
                "libreoffice_bin must be an absolute path (SEC-061)",
            ));
        }
        let s = bin.to_string_lossy();
        if s.split('/').any(|seg| seg == "..")
            || s.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(forbidden("libreoffice_bin contains unsafe characters"));
        }
        if !bin.is_file() {
            return Err(unsupported_feature(
                "configured soffice binary was not found on host",
            ));
        }
        fs::canonicalize(bin)
            .map_err(|_| unsupported_feature("configured soffice binary cannot be canonicalized"))
    }

    fn check_sandbox_policy(&self) -> NgcResult<bool> {
        if !self.config.sandbox_enabled {
            if self.config.is_prod || !self.config.allow_unsandboxed_dev {
                return Err(forbidden(
                    "unsandboxed LibreOffice execution is forbidden (SEC-070)",
                ));
            }
            return Ok(false);
        }
        let report = doctor_check();
        match report.backend {
            SandboxBackendKind::MacOsSeatbelt | SandboxBackendKind::LinuxBwrap
                if report.functional_probe_ok =>
            {
                Ok(true)
            }
            _ if !self.config.is_prod && self.config.allow_unsandboxed_dev => Ok(false),
            _ => Err(forbidden(
                "no functional OS sandbox available for LibreOffice execution (SEC-070)",
            )),
        }
    }
}

fn build_sandboxed_command(
    bin_canonical: &Path,
    work_dir: &Path,
    args: &[String],
    trust_tier: TrustTier,
) -> NgcResult<Command> {
    let work_canonical = fs::canonicalize(work_dir).unwrap_or_else(|_| work_dir.to_path_buf());
    let profile = SandboxProfile::restricted(trust_tier, work_canonical.clone());
    if cfg!(target_os = "macos") {
        let sbpl = render_macos_seatbelt_profile(&profile, bin_canonical, &work_canonical);
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.arg("-p").arg(sbpl).arg(bin_canonical).args(args);
        Ok(cmd)
    } else if cfg!(target_os = "linux") {
        let bwrap_args = render_linux_bwrap_args(&profile, bin_canonical, &work_canonical, args);
        let mut cmd = Command::new("bwrap");
        cmd.args(bwrap_args);
        Ok(cmd)
    } else {
        Err(forbidden(
            "OS sandbox unavailable on this platform (SEC-070)",
        ))
    }
}

async fn drain_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        if kept.len() < cap {
            let take = (cap - kept.len()).min(n);
            kept.extend_from_slice(&scratch[..take]);
        }
    }
    Ok(kept)
}

fn find_first_output_file(dir: &Path, target_fmt: &str) -> NgcResult<PathBuf> {
    let read = fs::read_dir(dir).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("cannot read LibreOffice output directory: {err}"),
        )
    })?;
    for entry in read.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(target_fmt))
        {
            return Ok(path);
        }
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::UpstreamError,
        format!("soffice produced no `.{target_fmt}` output file"),
    ))
}

fn normalize_target_format(raw: &str) -> NgcResult<String> {
    let fmt = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    if ALLOWED_CONVERT_FORMATS.contains(&fmt.as_str()) {
        Ok(fmt)
    } else {
        Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("unsupported conversion target format `{raw}`"),
        ))
    }
}

fn mime_for_office_format(fmt: &str) -> &'static str {
    match fmt {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        _ => "application/octet-stream",
    }
}
