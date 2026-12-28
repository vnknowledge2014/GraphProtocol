//! Sandboxed local media engine (`ffmpeg`, `ffprobe`, `remotion`) with fixed `argv`, clean env
//! allow-list, bounded timeouts & output sizes, canonical workspace containment, cooperative
//! cancellation RAII guard, and resumable scene checkpoints (`MED-003`, `MED-004`, `MED-007`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gap_core::artifact::{ArtifactRef, MediaProgressCheckpoint, MediaStage};
use gap_core::snapshot::TrustTier;
use gap_sec::authn::crypto::{blake3_hash, hex_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::artifact::{
    canonicalize_workspace_root, compute_artifact_ref, resolve_contained_path, verify_artifact_file,
};
use crate::error::MediaError;
use crate::timeline::MediaProject;

/// Default subprocess timeout (`30_000 ms`).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default maximum stdout/stderr bytes captured per subprocess invocation (`4 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum frames extracted in a single `media_extract_frames` call.
pub const DEFAULT_MAX_EXTRACT_FRAMES: usize = 64;

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\\', '\'', '"', '*', '?', '[', ']', '{', '}',
    '~', '!',
];

/// Supported output render container formats (`MED-007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RenderFormat {
    /// MP4 video container (`video/mp4`).
    Mp4,
    /// QuickTime MOV video container (`video/quicktime`).
    Mov,
    /// WebM video container (`video/webm`).
    Webm,
    /// Uncompressed WAV audio (`audio/wav`).
    Wav,
    /// MPEG audio (`audio/mpeg`).
    Mp3,
}

impl RenderFormat {
    /// Parses a format string case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Validation`] for unsupported formats.
    pub fn parse(raw: &str) -> Result<Self, MediaError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mp4" => Ok(Self::Mp4),
            "mov" => Ok(Self::Mov),
            "webm" => Ok(Self::Webm),
            "wav" => Ok(Self::Wav),
            "mp3" => Ok(Self::Mp3),
            other => Err(MediaError::Validation(format!(
                "unsupported render format `{other}` (expected mp4, mov, webm, wav, or mp3)"
            ))),
        }
    }

    /// Returns the file extension (without leading dot).
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Mov => "mov",
            Self::Webm => "webm",
            Self::Wav => "wav",
            Self::Mp3 => "mp3",
        }
    }

    /// Returns the canonical MIME type for this format.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Mp4 => "video/mp4",
            Self::Mov => "video/quicktime",
            Self::Webm => "video/webm",
            Self::Wav => "audio/wav",
            Self::Mp3 => "audio/mpeg",
        }
    }

    /// Returns the FFmpeg muxer `-f` token.
    #[must_use]
    pub const fn ffmpeg_muxer(self) -> &'static str {
        match self {
            Self::Mp4 => "mp4",
            Self::Mov => "mov",
            Self::Webm => "webm",
            Self::Wav => "wav",
            Self::Mp3 => "mp3",
        }
    }
}

/// Supported local render engines (`MED-007`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RenderEngine {
    /// Local `ffmpeg` CLI engine (default).
    #[default]
    Ffmpeg,
    /// Local `remotion` CLI renderer.
    Remotion,
}

impl RenderEngine {
    /// Parses an engine string case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Validation`] for unsupported engines.
    pub fn parse(raw: &str) -> Result<Self, MediaError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ffmpeg" => Ok(Self::Ffmpeg),
            "remotion" => Ok(Self::Remotion),
            other => Err(MediaError::Validation(format!(
                "unsupported render engine `{other}` (expected ffmpeg or remotion)"
            ))),
        }
    }
}

/// Validates an optional binary executable path strictly (`MED-007`, `SEC-061`, `SEC-070`).
///
/// Must be absolute with no `..`, NUL, whitespace, control characters, or shell metacharacters.
///
/// # Errors
///
/// Returns [`MediaError::Forbidden`] if the path violates safety rules.
pub fn validate_binary_path(label: &str, raw: &str) -> Result<PathBuf, MediaError> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.split('/').any(|seg| seg == "..")
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(MediaError::Forbidden(format!(
            "`{label}` must be an absolute path without `..`, whitespace, control chars, or shell metacharacters (MED-007)"
        )));
    }
    Ok(PathBuf::from(raw))
}

/// Outcome returned by [`SandboxedMediaRunner::render_timeline`] (`MED-004`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderOutcome {
    /// Verified rendered output [`ArtifactRef`].
    pub artifact: ArtifactRef,
    /// Scene IDs skipped because their verified checkpoint artifact was reused.
    pub skipped_scenes: Vec<String>,
    /// Scene IDs rendered during this invocation.
    pub rendered_scenes: Vec<String>,
    /// Map of scene ID -> verified intermediate scene artifact (persisted for resume).
    pub scene_artifacts: BTreeMap<String, ArtifactRef>,
    /// Deterministic sequence of progress checkpoints emitted during the run.
    pub checkpoints: Vec<MediaProgressCheckpoint>,
    /// Final checkpoint token (`Completed`).
    pub final_checkpoint: MediaProgressCheckpoint,
    /// Total cumulative cost spent in micro-units.
    pub cost_spent_micros: u64,
}

/// RAII drop guard tracking active sandboxed media jobs (`INV-12`).
struct ActiveJobGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveJobGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Sandboxed local CLI media runner (`MED-003`, `MED-004`, `MED-007`, `SEC-070`).
///
/// Executes only configured absolute binaries with fixed `argv`, cleared environment allow-list,
/// bounded timeouts and output capture, and strict workspace confinement (zero shell, zero sockets).
#[derive(Clone)]
pub struct SandboxedMediaRunner {
    workspace_root: PathBuf,
    ffmpeg_bin: Option<PathBuf>,
    ffprobe_bin: Option<PathBuf>,
    remotion_bin: Option<PathBuf>,
    timeout: Duration,
    max_output_bytes: usize,
    max_artifact_bytes: u64,
    trust_tier: TrustTier,
    default_ttl_secs: u64,
    active_jobs: Arc<AtomicUsize>,
}

impl SandboxedMediaRunner {
    /// Builds a validated [`SandboxedMediaRunner`] anchored at `workspace_root`.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if `workspace_root` does not exist / is not a directory, or any
    /// configured binary path violates `SEC-061`/`SEC-070`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        workspace_root: &Path,
        ffmpeg_bin: Option<&str>,
        ffprobe_bin: Option<&str>,
        remotion_bin: Option<&str>,
        timeout: Duration,
        max_output_bytes: usize,
        max_artifact_bytes: u64,
        trust_tier: TrustTier,
        default_ttl_secs: u64,
    ) -> Result<Self, MediaError> {
        let canonical = canonicalize_workspace_root(workspace_root)?;
        let ffmpeg = ffmpeg_bin
            .map(|p| validate_binary_path("ffmpeg_bin", p))
            .transpose()?;
        let ffprobe = ffprobe_bin
            .map(|p| validate_binary_path("ffprobe_bin", p))
            .transpose()?;
        let remotion = remotion_bin
            .map(|p| validate_binary_path("remotion_bin", p))
            .transpose()?;
        if default_ttl_secs == 0 {
            return Err(MediaError::Validation(
                "default_ttl_secs must be >= 1".to_owned(),
            ));
        }
        Ok(Self {
            workspace_root: canonical,
            ffmpeg_bin: ffmpeg,
            ffprobe_bin: ffprobe,
            remotion_bin: remotion,
            timeout: timeout.max(Duration::from_millis(50)),
            max_output_bytes: max_output_bytes.max(1024),
            max_artifact_bytes: max_artifact_bytes.max(1),
            trust_tier,
            default_ttl_secs,
            active_jobs: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Returns the canonical confined workspace root directory.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns the number of currently active media subprocess jobs (`INV-12`).
    #[must_use]
    pub fn active_jobs(&self) -> usize {
        self.active_jobs.load(Ordering::Acquire)
    }

    /// Returns whether the configured `ffmpeg`, `ffprobe`, and `remotion` binaries exist on disk.
    #[must_use]
    pub fn binary_availability(&self) -> (bool, bool, bool) {
        let exists = |p: &Option<PathBuf>| p.as_ref().is_some_and(|b| b.is_file());
        (
            exists(&self.ffmpeg_bin),
            exists(&self.ffprobe_bin),
            exists(&self.remotion_bin),
        )
    }

    fn require_bin(&self, name: &str, opt: Option<&PathBuf>) -> Result<PathBuf, MediaError> {
        let Some(path) = opt else {
            return Err(MediaError::UnsupportedFeature(format!(
                "{name} binary is not configured (MED-007)"
            )));
        };
        if !path.is_file() {
            return Err(MediaError::UnsupportedFeature(format!(
                "{name} binary is absent at configured path (MED-007)"
            )));
        }
        Ok(path.clone())
    }

    async fn run_command(
        &self,
        bin_name: &str,
        bin_path: &Path,
        args: &[String],
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, MediaError> {
        if cancel.is_cancelled() {
            return Err(MediaError::Cancelled);
        }
        for (idx, arg) in args.iter().enumerate() {
            if arg.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
                return Err(MediaError::Forbidden(format!(
                    "unsafe control byte in {bin_name} argv[{idx}]"
                )));
            }
        }

        let mut cmd = Command::new(bin_path);
        cmd.args(args)
            .current_dir(&self.workspace_root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                MediaError::UnsupportedFeature(format!("{bin_name} binary not found (MED-007)"))
            } else {
                MediaError::EngineFailed(format!("failed to spawn {bin_name}: {err}"))
            }
        })?;

        let Some(stdout) = child.stdout.take() else {
            return Err(MediaError::Internal(format!(
                "missing stdout pipe for {bin_name}"
            )));
        };
        let Some(stderr) = child.stderr.take() else {
            return Err(MediaError::Internal(format!(
                "missing stderr pipe for {bin_name}"
            )));
        };
        let max_out = self.max_output_bytes;

        let exec_fut = async {
            let (out_res, err_res, status_res) = tokio::join!(
                read_bounded(stdout, max_out),
                read_bounded(stderr, max_out),
                child.wait()
            );
            let out = out_res?;
            let err_bytes = err_res?;
            let status = status_res
                .map_err(|e| MediaError::EngineFailed(format!("{bin_name} wait failed: {e}")))?;
            if !status.success() {
                let stderr_snippet = String::from_utf8_lossy(&err_bytes);
                let trimmed = stderr_snippet.trim();
                let short: String = trimmed.chars().take(180).collect();
                return Err(MediaError::EngineFailed(format!(
                    "{bin_name} exited with status {status}: {short}"
                )));
            }
            Ok(out)
        };

        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let _ = child.kill().await;
                Err(MediaError::Cancelled)
            }
            timed = tokio::time::timeout(self.timeout, exec_fut) => {
                match timed {
                    Ok(res) => res,
                    Err(_) => {
                        let _ = child.kill().await;
                        Err(MediaError::DeadlineExceeded(format!(
                            "{bin_name} exceeded timeout of {}ms",
                            self.timeout.as_millis()
                        )))
                    }
                }
            }
        }
    }

    /// Probes a verified workspace artifact via `ffprobe` (`MED-001`, `MED-003`, `MED-007`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if verification fails, `ffprobe` is absent (`GAP_UNSUPPORTED_FEATURE`),
    /// times out, is cancelled, or returns malformed metadata.
    pub async fn probe(
        &self,
        artifact: &ArtifactRef,
        cancel: &CancellationToken,
    ) -> Result<ArtifactRef, MediaError> {
        let _guard = ActiveJobGuard::acquire(&self.active_jobs);
        let verified = verify_artifact_file(
            &self.workspace_root,
            artifact,
            self.max_artifact_bytes,
            None,
            None,
        )?;
        let bin = self.require_bin("ffprobe", self.ffprobe_bin.as_ref())?;
        let args = vec![
            "-v".to_owned(),
            "quiet".to_owned(),
            "-print_format".to_owned(),
            "json".to_owned(),
            "-show_format".to_owned(),
            "-show_streams".to_owned(),
            "-i".to_owned(),
            verified.canonical_path.to_string_lossy().into_owned(),
        ];
        let stdout = self.run_command("ffprobe", &bin, &args, cancel).await?;
        let parsed: Value = serde_json::from_slice(&stdout).map_err(|err| {
            MediaError::EngineFailed(format!("ffprobe returned invalid JSON: {err}"))
        })?;

        let mut duration_ms = artifact.duration_ms;
        if let Some(dur_str) = parsed
            .get("format")
            .and_then(|f| f.get("duration"))
            .and_then(Value::as_str)
            && let Ok(secs) = dur_str.parse::<f64>()
            && secs.is_finite()
            && secs >= 0.0
        {
            duration_ms = Some((secs * 1000.0).round() as u64);
        }

        let mut width = artifact.width;
        let mut height = artifact.height;
        let mut fps = artifact.fps;
        let mut found_width = false;
        let mut found_height = false;
        let mut found_fps = false;
        if let Some(streams) = parsed.get("streams").and_then(Value::as_array) {
            for stream in streams {
                if duration_ms.is_none()
                    && let Some(ds) = stream.get("duration").and_then(Value::as_str)
                    && let Ok(secs) = ds.parse::<f64>()
                    && secs.is_finite()
                    && secs >= 0.0
                {
                    duration_ms = Some((secs * 1000.0).round() as u64);
                }
                if !found_width
                    && let Some(w) = stream.get("width").and_then(Value::as_u64)
                    && w > 0
                    && let Ok(w32) = u32::try_from(w)
                {
                    width = Some(w32);
                    found_width = true;
                }
                if !found_height
                    && let Some(h) = stream.get("height").and_then(Value::as_u64)
                    && h > 0
                    && let Ok(h32) = u32::try_from(h)
                {
                    height = Some(h32);
                    found_height = true;
                }
                if !found_fps {
                    let rate_raw = stream
                        .get("avg_frame_rate")
                        .and_then(Value::as_str)
                        .filter(|s| *s != "0/0")
                        .or_else(|| stream.get("r_frame_rate").and_then(Value::as_str));
                    if let Some(rate_str) = rate_raw
                        && let Some(parsed_fps) = parse_ffprobe_rate(rate_str)
                    {
                        fps = Some(parsed_fps);
                        found_fps = true;
                    }
                }
            }
        }

        let updated = ArtifactRef {
            artifact_id: artifact.artifact_id.clone(),
            uri: artifact.uri.clone(),
            mime_type: verified.detected_mime,
            byte_size: verified.byte_size,
            blake3_digest: verified.blake3_digest,
            duration_ms,
            width,
            height,
            fps,
            ttl_secs: artifact.ttl_secs,
            trust_tier: artifact.trust_tier,
        };
        updated.validate()?;
        Ok(updated)
    }

    /// Extracts PNG frames at `timestamps_ms` via sandboxed `ffmpeg` (`MED-001`, `MED-003`, `MED-007`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] on invalid timestamps, unverified input, missing `ffmpeg`, timeout,
    /// cancellation, or invalid output magic bytes.
    pub async fn extract_frames(
        &self,
        artifact: &ArtifactRef,
        timestamps_ms: &[u64],
        output_dir_rel: &str,
        cancel: &CancellationToken,
    ) -> Result<Vec<ArtifactRef>, MediaError> {
        let _guard = ActiveJobGuard::acquire(&self.active_jobs);
        if timestamps_ms.is_empty() || timestamps_ms.len() > DEFAULT_MAX_EXTRACT_FRAMES {
            return Err(MediaError::Validation(format!(
                "timestamps_ms count must be within 1..={DEFAULT_MAX_EXTRACT_FRAMES}"
            )));
        }
        let verified = verify_artifact_file(
            &self.workspace_root,
            artifact,
            self.max_artifact_bytes,
            None,
            None,
        )?;
        if let Some(dur) = artifact.duration_ms {
            for &ts in timestamps_ms {
                if ts > dur {
                    return Err(MediaError::Validation(format!(
                        "timestamp {ts}ms exceeds artifact duration {dur}ms"
                    )));
                }
            }
        }
        let bin = self.require_bin("ffmpeg", self.ffmpeg_bin.as_ref())?;
        let mut results = Vec::with_capacity(timestamps_ms.len());

        for &ts_ms in timestamps_ms {
            if cancel.is_cancelled() {
                return Err(MediaError::Cancelled);
            }
            let safe_rel = format!(
                "{output_dir_rel}/frame_{}_{ts_ms}.png",
                sanitize_file_stem(&artifact.artifact_id)
            );
            let out_path = resolve_contained_path(&self.workspace_root, &safe_rel, false)?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|err| {
                    MediaError::Internal(format!("failed to create frames directory: {err}"))
                })?;
            }
            let ss_arg = format!("{}.{:03}", ts_ms / 1000, ts_ms % 1000);
            let args = vec![
                "-nostdin".to_owned(),
                "-y".to_owned(),
                "-v".to_owned(),
                "error".to_owned(),
                "-ss".to_owned(),
                ss_arg,
                "-i".to_owned(),
                verified.canonical_path.to_string_lossy().into_owned(),
                "-frames:v".to_owned(),
                "1".to_owned(),
                "-f".to_owned(),
                "image2".to_owned(),
                out_path.to_string_lossy().into_owned(),
            ];
            let _ = self.run_command("ffmpeg", &bin, &args, cancel).await?;
            let frame_id = format!("{}-f{ts_ms}", sanitize_file_stem(&artifact.artifact_id));
            let frame_ref = compute_artifact_ref(
                &self.workspace_root,
                frame_id,
                &out_path,
                "image/png",
                None,
                artifact.width,
                artifact.height,
                None,
                self.default_ttl_secs,
                self.trust_tier,
                self.max_artifact_bytes,
            )?;
            results.push(frame_ref);
        }
        Ok(results)
    }

    /// Renders a validated [`MediaProject`] scene-by-scene with deterministic resumable
    /// [`MediaProgressCheckpoint`] emission (`MED-003`, `MED-004`, `MED-007`).
    ///
    /// Already-completed scenes present in `existing_scene_artifacts` are verified on disk
    /// (`BLAKE3`, size, magic bytes) and skipped on resume; corrupted cached scene artifacts fail
    /// closed with [`MediaError::IntegrityMismatch`].
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] on validation/integrity failures, missing binary, timeout, or cancellation.
    #[allow(clippy::too_many_arguments)]
    pub async fn render_timeline(
        &self,
        project: &MediaProject,
        format: RenderFormat,
        engine: RenderEngine,
        job_id: &str,
        resume_checkpoint: Option<&MediaProgressCheckpoint>,
        existing_scene_artifacts: &BTreeMap<String, ArtifactRef>,
        scene_costs_micros: &BTreeMap<String, u64>,
        cancel: &CancellationToken,
    ) -> Result<RenderOutcome, MediaError> {
        let _guard = ActiveJobGuard::acquire(&self.active_jobs);
        project.validate()?;
        if job_id.trim().is_empty() || job_id.chars().any(char::is_control) {
            return Err(MediaError::Validation(
                "job_id must be non-empty without control chars".to_owned(),
            ));
        }
        if let Some(cp) = resume_checkpoint {
            cp.validate()?;
            if cp.job_id != job_id {
                return Err(MediaError::Validation(
                    "resume_checkpoint.job_id does not match job_id".to_owned(),
                ));
            }
        }
        let bin = match engine {
            RenderEngine::Ffmpeg => self.require_bin("ffmpeg", self.ffmpeg_bin.as_ref())?,
            RenderEngine::Remotion => self.require_bin("remotion", self.remotion_bin.as_ref())?,
        };

        let total_units = u64::try_from(project.sequences.len()).unwrap_or(u64::MAX);
        let mut checkpoints = Vec::new();
        let mut cost_spent_micros = resume_checkpoint.map_or(0_u64, |c| c.cost_spent_micros);
        let mut completed_units = 0_u64;
        let mut last_artifact_id = None;
        let mut skipped_scenes = Vec::new();
        let mut rendered_scenes = Vec::new();
        let mut scene_artifacts = BTreeMap::new();
        let mut ordered_scene_paths = Vec::with_capacity(project.sequences.len());

        let emit = |stage: MediaStage,
                    done: u64,
                    last_id: Option<&str>,
                    spent: u64|
         -> MediaProgressCheckpoint {
            let token_seed = format!("{job_id}:{}:{done}:{spent}", stage_slug(stage));
            let digest = hex_encode(&blake3_hash(token_seed.as_bytes()));
            MediaProgressCheckpoint {
                job_id: job_id.to_owned(),
                stage,
                completed_units: done,
                total_units: Some(total_units),
                last_artifact_id: last_id.map(str::to_owned),
                resume_token: format!("tok-{done}-{}", &digest[..16]),
                cost_spent_micros: spent,
            }
        };

        checkpoints.push(emit(MediaStage::Queued, 0, None, cost_spent_micros));
        checkpoints.push(emit(MediaStage::Probing, 0, None, cost_spent_micros));

        // Verify all referenced input clip artifacts before executing subprocesses (`MED-003`).
        let mut verified_inputs: BTreeMap<String, PathBuf> = BTreeMap::new();
        for seq in &project.sequences {
            for track in &seq.tracks {
                for clip in &track.clips {
                    if !verified_inputs.contains_key(&clip.artifact_ref.artifact_id) {
                        let v = verify_artifact_file(
                            &self.workspace_root,
                            &clip.artifact_ref,
                            self.max_artifact_bytes,
                            None,
                            None,
                        )?;
                        verified_inputs
                            .insert(clip.artifact_ref.artifact_id.clone(), v.canonical_path);
                    }
                }
            }
        }

        let tenant_stem = sanitize_tenant_segment(&project.tenant_id);
        let job_stem = sanitize_file_stem(job_id);
        let project_stem = sanitize_file_stem(&project.project_id);

        for seq in &project.sequences {
            if cancel.is_cancelled() {
                return Err(MediaError::Cancelled);
            }
            let scene_stem = sanitize_file_stem(&seq.sequence_id);
            if let Some(cached) = existing_scene_artifacts.get(&seq.sequence_id) {
                // Verify cached scene output strictly before skipping (`MED-003`, `MED-004`).
                let v = verify_artifact_file(
                    &self.workspace_root,
                    cached,
                    self.max_artifact_bytes,
                    None,
                    None,
                )?;
                skipped_scenes.push(seq.sequence_id.clone());
                scene_artifacts.insert(seq.sequence_id.clone(), cached.clone());
                ordered_scene_paths.push(v.canonical_path);
                completed_units = completed_units.saturating_add(1);
                last_artifact_id = Some(cached.artifact_id.clone());
                checkpoints.push(emit(
                    MediaStage::Rendering,
                    completed_units,
                    last_artifact_id.as_deref(),
                    cost_spent_micros,
                ));
                continue;
            }

            let scene_rel = format!(
                "renders/{tenant_stem}/{project_stem}/{job_stem}/scene_{scene_stem}.{}",
                format.extension()
            );
            let scene_out = resolve_contained_path(&self.workspace_root, &scene_rel, false)?;
            if let Some(parent) = scene_out.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|err| {
                    MediaError::Internal(format!("failed to create scene render dir: {err}"))
                })?;
            }

            match engine {
                RenderEngine::Ffmpeg => {
                    let mut args = vec![
                        "-nostdin".to_owned(),
                        "-y".to_owned(),
                        "-v".to_owned(),
                        "error".to_owned(),
                    ];
                    let mut input_count = 0_usize;
                    for track in &seq.tracks {
                        for clip in &track.clips {
                            if let Some(p) = verified_inputs.get(&clip.artifact_ref.artifact_id) {
                                args.push("-i".to_owned());
                                args.push(p.to_string_lossy().into_owned());
                                input_count = input_count.saturating_add(1);
                            }
                        }
                    }
                    if input_count == 0 {
                        return Err(MediaError::Validation(format!(
                            "sequence `{}` contains no input clips",
                            seq.sequence_id
                        )));
                    }
                    args.push("-f".to_owned());
                    args.push(format.ffmpeg_muxer().to_owned());
                    args.push(scene_out.to_string_lossy().into_owned());
                    let _ = self.run_command("ffmpeg", &bin, &args, cancel).await?;
                }
                RenderEngine::Remotion => {
                    let manifest_rel = format!(
                        "renders/{tenant_stem}/{project_stem}/{job_stem}/scene_{scene_stem}.json"
                    );
                    let manifest_path =
                        resolve_contained_path(&self.workspace_root, &manifest_rel, false)?;
                    let manifest_bytes = serde_json::to_vec(seq).map_err(|err| {
                        MediaError::Internal(format!("failed to serialize scene manifest: {err}"))
                    })?;
                    tokio::fs::write(&manifest_path, manifest_bytes)
                        .await
                        .map_err(|err| {
                            MediaError::Internal(format!("failed to write scene manifest: {err}"))
                        })?;
                    let args = vec![
                        "render".to_owned(),
                        "--entry".to_owned(),
                        manifest_path.to_string_lossy().into_owned(),
                        "--output".to_owned(),
                        scene_out.to_string_lossy().into_owned(),
                        "--format".to_owned(),
                        format.extension().to_owned(),
                    ];
                    let _ = self.run_command("remotion", &bin, &args, cancel).await?;
                }
            }

            let scene_art_id = format!("{job_stem}-{scene_stem}");
            let scene_ref = compute_artifact_ref(
                &self.workspace_root,
                scene_art_id,
                &scene_out,
                format.mime_type(),
                Some(seq.duration_ms()),
                Some(project.width),
                Some(project.height),
                Some(project.fps),
                self.default_ttl_secs,
                self.trust_tier,
                self.max_artifact_bytes,
            )?;
            let scene_cost = scene_costs_micros
                .get(&seq.sequence_id)
                .copied()
                .unwrap_or(0);
            cost_spent_micros = cost_spent_micros.saturating_add(scene_cost);
            completed_units = completed_units.saturating_add(1);
            last_artifact_id = Some(scene_ref.artifact_id.clone());
            rendered_scenes.push(seq.sequence_id.clone());
            ordered_scene_paths.push(scene_out);
            scene_artifacts.insert(seq.sequence_id.clone(), scene_ref);
            checkpoints.push(emit(
                MediaStage::Rendering,
                completed_units,
                last_artifact_id.as_deref(),
                cost_spent_micros,
            ));
        }

        if ordered_scene_paths.is_empty() {
            return Err(MediaError::Validation(
                "project contains no sequences to render".to_owned(),
            ));
        }

        checkpoints.push(emit(
            MediaStage::Muxing,
            completed_units,
            last_artifact_id.as_deref(),
            cost_spent_micros,
        ));

        let final_rel = format!(
            "renders/{tenant_stem}/{project_stem}/{job_stem}/final.{}",
            format.extension()
        );
        let final_out = resolve_contained_path(&self.workspace_root, &final_rel, false)?;
        if let Some(parent) = final_out.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(|err| {
                MediaError::Internal(format!("failed to create final render dir: {err}"))
            })?;
        }

        match engine {
            RenderEngine::Ffmpeg => {
                let mut args = vec![
                    "-nostdin".to_owned(),
                    "-y".to_owned(),
                    "-v".to_owned(),
                    "error".to_owned(),
                ];
                for p in &ordered_scene_paths {
                    args.push("-i".to_owned());
                    args.push(p.to_string_lossy().into_owned());
                }
                args.push("-c".to_owned());
                args.push("copy".to_owned());
                args.push("-f".to_owned());
                args.push(format.ffmpeg_muxer().to_owned());
                args.push(final_out.to_string_lossy().into_owned());
                let _ = self.run_command("ffmpeg", &bin, &args, cancel).await?;
            }
            RenderEngine::Remotion => {
                let first = &ordered_scene_paths[0];
                tokio::fs::copy(first, &final_out).await.map_err(|err| {
                    MediaError::Internal(format!("failed to finalize remotion output: {err}"))
                })?;
            }
        }

        checkpoints.push(emit(
            MediaStage::Verifying,
            completed_units,
            last_artifact_id.as_deref(),
            cost_spent_micros,
        ));

        let total_dur = project
            .sequences
            .iter()
            .fold(0_u64, |acc, s| acc.saturating_add(s.duration_ms()));
        let final_artifact = compute_artifact_ref(
            &self.workspace_root,
            format!("{job_stem}-final"),
            &final_out,
            format.mime_type(),
            if total_dur > 0 { Some(total_dur) } else { None },
            Some(project.width),
            Some(project.height),
            Some(project.fps),
            self.default_ttl_secs,
            self.trust_tier,
            self.max_artifact_bytes,
        )?;
        let final_checkpoint = emit(
            MediaStage::Completed,
            completed_units,
            Some(&final_artifact.artifact_id),
            cost_spent_micros,
        );
        checkpoints.push(final_checkpoint.clone());

        Ok(RenderOutcome {
            artifact: final_artifact,
            skipped_scenes,
            rendered_scenes,
            scene_artifacts,
            checkpoints,
            final_checkpoint,
            cost_spent_micros,
        })
    }
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, MediaError> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|err| MediaError::EngineFailed(format!("pipe read failed: {err}")))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err(MediaError::BudgetExceeded(format!(
                "subprocess output exceeded cap of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn parse_ffprobe_rate(raw: &str) -> Option<f64> {
    let (num_s, den_s) = raw.split_once('/')?;
    let num: f64 = num_s.parse().ok()?;
    let den: f64 = den_s.parse().ok()?;
    if !num.is_finite() || !den.is_finite() || num <= 0.0 || den <= 0.0 {
        return None;
    }
    let fps = num / den;
    if fps.is_finite() && fps > 0.0 {
        Some(fps)
    } else {
        None
    }
}

pub(crate) fn sanitize_tenant_segment(raw: &str) -> String {
    let digest = hex_encode(&blake3_hash(raw.as_bytes()));
    format!("t-{}", &digest[..16])
}

fn sanitize_file_stem(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for b in raw.bytes().take(64) {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "item".to_owned()
    } else {
        out
    }
}

const fn stage_slug(stage: MediaStage) -> &'static str {
    match stage {
        MediaStage::Queued => "queued",
        MediaStage::Probing => "probing",
        MediaStage::Transcoding => "transcoding",
        MediaStage::Rendering => "rendering",
        MediaStage::Muxing => "muxing",
        MediaStage::Verifying => "verifying",
        MediaStage::Completed => "completed",
        MediaStage::Failed => "failed",
        MediaStage::Cancelled => "cancelled",
    }
}
