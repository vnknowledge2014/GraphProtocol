//! Native Graph Connector (`Connector`) implementation for `gap-ngc-media`
//! (`L4`, `no_ml`, `spec/23-media-artifacts.md`, `MED-001`..`MED-008`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gap_core::artifact::{ArtifactRef, CostBudgetCap, MediaProgressCheckpoint, MediaStage};
use gap_core::config::MediaBranchSpec;
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::foreach::{ForeachConfig, foreach};
use gap_ngc_sdk::json::{from_json_str, to_json_string};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
    HealthResponse, MutateRequest, MutateResponse, MutationOutcome, OpKind, OperationDescriptor,
    Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus, SideEffectHint, VariableSet,
};
use gap_sec::authn::crypto::{Ed25519VerifyingKey, blake3_hash, ct_eq, hex_encode};
use gap_sec::vault::Redactor;
use serde_json::{Value, json};

use crate::MEDIA_PROTOCOL_TAG;
use crate::artifact::{
    DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_ARTIFACTS_PER_TENANT, StoredArtifact,
    TenantArtifactRegistry, compute_artifact_ref, detect_mime_from_bytes, mime_types_compatible,
    spotlight_text, verify_artifact_file,
};
use crate::budget::{
    CostGateOutcome, DEFAULT_MAX_APPROVAL_AGE_SECS, MediaApprovalProof, MediaPricing,
    enforce_cost_gate, estimate_project_cost,
};
use crate::error::MediaError;
use crate::providers::{
    MediaProvider, ProviderJobRequest, ProviderJobState, ProviderRuntimeConfig, build_provider,
};
use crate::runner::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, RenderEngine, RenderFormat, SandboxedMediaRunner,
    sanitize_tenant_segment,
};
use crate::timeline::{MediaProject, export_otio_v1, import_otio_v1};

/// Read a stored timeline project (with spotlighted untrusted text, `MED-008`).
pub const OP_MEDIA_PROJECT: &str = "media_project";
/// Estimate deterministic render cost in micro-units (`MED-005`).
pub const OP_MEDIA_ESTIMATE_COST: &str = "media_estimate_cost";
/// Verify BLAKE3 digest, exact byte size, path containment, and magic-byte MIME (`MED-001`..`MED-003`).
pub const OP_MEDIA_VERIFY_ARTIFACT: &str = "media_verify_artifact";
/// Probe a verified artifact using sandboxed `ffprobe` (`MED-007`).
pub const OP_MEDIA_PROBE: &str = "media_probe";
/// Extract bounded PNG frames at requested timestamps using sandboxed `ffmpeg` (`MED-007`).
pub const OP_MEDIA_EXTRACT_FRAMES: &str = "media_extract_frames";
/// Export a project to lossless OTIO v1 JSON (`MED-008`).
pub const OP_MEDIA_EXPORT_OTIO: &str = "media_export_otio";
/// Import and strictly validate an OTIO v1 JSON document (`MED-002`, `MED-008`).
pub const OP_MEDIA_IMPORT_OTIO: &str = "media_import_otio";
/// Cost-capped, approval-gated, resumable timeline render (`MED-004`, `MED-005`, `MED-007`).
pub const OP_MEDIA_RENDER_TIMELINE: &str = "media_render_timeline";
/// List configured AI video/film generation providers (`MED-009`).
pub const OP_MEDIA_LIST_PROVIDERS: &str = "media_list_providers";
/// Inspect tenant-scoped generative media job status (`MED-012`, `MED-014`).
pub const OP_MEDIA_JOB_STATUS: &str = "media_job_status";
/// Cost-capped, approval-gated AI video clip generation (`MED-009`..`MED-014`).
pub const OP_MEDIA_GENERATE_CLIP: &str = "media_generate_clip";

/// All GraphQL operations exposed by [`MediaConnector`].
pub const MEDIA_OPERATIONS: &[&str] = &[
    OP_MEDIA_PROJECT,
    OP_MEDIA_ESTIMATE_COST,
    OP_MEDIA_VERIFY_ARTIFACT,
    OP_MEDIA_PROBE,
    OP_MEDIA_EXTRACT_FRAMES,
    OP_MEDIA_EXPORT_OTIO,
    OP_MEDIA_IMPORT_OTIO,
    OP_MEDIA_RENDER_TIMELINE,
    OP_MEDIA_LIST_PROVIDERS,
    OP_MEDIA_JOB_STATUS,
    OP_MEDIA_GENERATE_CLIP,
];

/// GraphQL SDL exposed by [`MediaConnector`] (`MED-006`, `MED-008`..`MED-014`).
pub const SCHEMA_SDL: &str = r#"
type Query {
  media_project(projectId: ID!): JSON!
  media_estimate_cost(projectId: ID!, format: String, engine: String): JSON!
  media_verify_artifact(artifactRef: JSON!): JSON!
  media_probe(artifactRef: JSON!): JSON!
  media_extract_frames(artifactRef: JSON!, timestampsMs: [Int!]!): [JSON!]!
  media_export_otio(projectId: ID!): JSON!
  media_list_providers: [JSON!]!
  media_job_status(jobId: ID!): JSON!
}

type Mutation {
  media_import_otio(otioJson: JSON!): JSON!
  media_render_timeline(
    projectId: ID!
    format: String!
    engine: String
    dryRun: Boolean
    approvalProof: JSON
    resumeCheckpoint: JSON
  ): JSON!
  media_generate_clip(
    providerId: ID!
    prompt: String!
    durationSecs: Int!
    aspectRatio: String
    workflowJson: JSON
    dryRun: Boolean
    approvalProof: JSON
    resumeCheckpoint: JSON
  ): JSON!
}
"#;

const MAX_REPLAY_IDS_PER_TENANT: usize = 1_024;
const MAX_CHECKPOINTS_PER_TENANT: usize = 512;
const DEFAULT_TTL_SECS: u64 = 3_600;

/// Configuration for constructing a [`MediaConnector`] (`MED-001`..`MED-008`).
pub struct MediaConnectorConfig {
    /// Connector instance identifier.
    pub connector_id: String,
    /// Connector semantic version.
    pub connector_version: String,
    /// Resolved absolute path to the media branch workspace directory.
    pub workspace_root: PathBuf,
    /// Declarative branch specification (`[branches.media]`).
    pub spec: MediaBranchSpec,
    /// Trust tier assigned to this media branch (`T1` default per `gap-core`).
    pub trust_tier: TrustTier,
    /// Optional Ed25519 verifying key for `ApprovalProof` checks above threshold (`MED-005`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Maximum allowed age / clock skew for approval timestamps in seconds.
    pub max_approval_age_secs: i64,
    /// Subprocess execution timeout.
    pub timeout: Duration,
    /// Maximum bytes captured from subprocess stdout/stderr.
    pub max_output_bytes: usize,
    /// Maximum verified artifact byte size.
    pub max_artifact_bytes: u64,
    /// Default TTL in seconds for generated artifacts (`MED-003`).
    pub default_ttl_secs: u64,
    /// Deterministic micro-unit pricing schedule (`MED-005`).
    pub pricing: MediaPricing,
    /// Shared secret redactor (`INV-15`).
    pub redactor: Arc<Redactor>,
    /// Optional resolved AI video/film provider runtime configurations (`MED-009`..`MED-014`).
    pub providers: Vec<ProviderRuntimeConfig>,
}

impl MediaConnectorConfig {
    /// Builds a config from a validated [`MediaBranchSpec`] and resolved `workspace_root`.
    #[must_use]
    pub fn from_branch_spec(
        connector_id: impl Into<String>,
        workspace_root: PathBuf,
        spec: MediaBranchSpec,
    ) -> Self {
        Self {
            connector_id: connector_id.into(),
            connector_version: "0.1.0".to_owned(),
            workspace_root,
            spec,
            trust_tier: TrustTier::T1,
            approval_verifying_key: None,
            max_approval_age_secs: DEFAULT_MAX_APPROVAL_AGE_SECS,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            default_ttl_secs: DEFAULT_TTL_SECS,
            pricing: MediaPricing::default(),
            redactor: Arc::new(Redactor::new()),
            providers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct CheckpointRecord {
    scene_artifacts: BTreeMap<String, ArtifactRef>,
    last_checkpoint: MediaProgressCheckpoint,
}

#[derive(Debug, Clone, serde::Serialize)]
struct ProviderJobRecord {
    job_id: String,
    provider_id: String,
    remote_job_id: String,
    status: String,
    artifact: Option<ArtifactRef>,
    error: Option<String>,
    cost_spent_micros: u64,
    checkpoint: MediaProgressCheckpoint,
}

struct MediaConnectorState {
    artifacts: TenantArtifactRegistry,
    projects: BTreeMap<(String, String), MediaProject>,
    checkpoints: BTreeMap<String, BTreeMap<String, CheckpointRecord>>,
    provider_jobs: BTreeMap<String, BTreeMap<String, ProviderJobRecord>>,
    approval_replay: BTreeMap<String, HashMap<String, i64>>,
}

struct MediaConnectorInner {
    connector_id: String,
    connector_version: String,
    spec_hash: String,
    cost_cap: CostBudgetCap,
    trust_tier: TrustTier,
    approval_verifying_key: Option<Ed25519VerifyingKey>,
    max_approval_age_secs: i64,
    max_artifact_bytes: u64,
    default_ttl_secs: u64,
    pricing: MediaPricing,
    runner: SandboxedMediaRunner,
    providers: BTreeMap<String, Arc<dyn MediaProvider>>,
    redactor: Arc<Redactor>,
    state: Mutex<MediaConnectorState>,
}

/// Layer-`L4` zero-ML media [`Connector`] (`MED-001`..`MED-014`, `ADR-064`, `ADR-066`).
#[derive(Clone)]
pub struct MediaConnector {
    inner: Arc<MediaConnectorInner>,
}

impl MediaConnector {
    /// Validates `config` and constructs a [`MediaConnector`].
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if `cost_cap`, `workspace_root`, binary paths, or providers are invalid.
    pub fn new(config: MediaConnectorConfig) -> Result<Self, MediaError> {
        let cost_cap = CostBudgetCap {
            max_cost_micros: config.spec.max_cost_micros,
            require_approval_above_micros: config.spec.require_approval_above_micros,
        };
        cost_cap.validate()?;
        let mut providers = BTreeMap::new();
        for pcfg in config.providers {
            let pid = pcfg.spec.id.clone();
            if providers.contains_key(&pid) {
                return Err(MediaError::Validation(format!(
                    "duplicate media provider id `{pid}` (MED-009)"
                )));
            }
            let built = build_provider(pcfg)?;
            providers.insert(pid, built);
        }
        let runner = SandboxedMediaRunner::new(
            &config.workspace_root,
            config.spec.ffmpeg_bin.as_deref(),
            config.spec.ffprobe_bin.as_deref(),
            config.spec.remotion_bin.as_deref(),
            config.timeout,
            config.max_output_bytes,
            config.max_artifact_bytes,
            config.trust_tier,
            config.default_ttl_secs,
        )?;
        let hash_input = format!(
            "{}:{}:{}:{}:{}",
            config.connector_id,
            config.connector_version,
            MEDIA_PROTOCOL_TAG,
            trust_label(config.trust_tier),
            SCHEMA_SDL
        );
        let spec_hash = hex_encode(&blake3_hash(hash_input.as_bytes()));

        Ok(Self {
            inner: Arc::new(MediaConnectorInner {
                connector_id: config.connector_id,
                connector_version: config.connector_version,
                spec_hash,
                cost_cap,
                trust_tier: config.trust_tier,
                approval_verifying_key: config.approval_verifying_key,
                max_approval_age_secs: config.max_approval_age_secs,
                max_artifact_bytes: config.max_artifact_bytes,
                default_ttl_secs: config.default_ttl_secs,
                pricing: config.pricing,
                runner,
                providers,
                redactor: config.redactor,
                state: Mutex::new(MediaConnectorState {
                    artifacts: TenantArtifactRegistry::new(DEFAULT_MAX_ARTIFACTS_PER_TENANT),
                    projects: BTreeMap::new(),
                    checkpoints: BTreeMap::new(),
                    provider_jobs: BTreeMap::new(),
                    approval_replay: BTreeMap::new(),
                }),
            }),
        })
    }

    /// Returns a clone configured with an Ed25519 verifying key for `ApprovalProof` checks (`MED-005`).
    #[must_use]
    pub fn with_approval_verifying_key(&self, key: Ed25519VerifyingKey) -> Self {
        let mut inner_clone = MediaConnectorInner {
            connector_id: self.inner.connector_id.clone(),
            connector_version: self.inner.connector_version.clone(),
            spec_hash: self.inner.spec_hash.clone(),
            cost_cap: self.inner.cost_cap,
            trust_tier: self.inner.trust_tier,
            approval_verifying_key: Some(key),
            max_approval_age_secs: self.inner.max_approval_age_secs,
            max_artifact_bytes: self.inner.max_artifact_bytes,
            default_ttl_secs: self.inner.default_ttl_secs,
            pricing: self.inner.pricing,
            runner: self.inner.runner.clone(),
            providers: self.inner.providers.clone(),
            redactor: Arc::clone(&self.inner.redactor),
            state: Mutex::new(MediaConnectorState {
                artifacts: TenantArtifactRegistry::new(DEFAULT_MAX_ARTIFACTS_PER_TENANT),
                projects: BTreeMap::new(),
                checkpoints: BTreeMap::new(),
                provider_jobs: BTreeMap::new(),
                approval_replay: BTreeMap::new(),
            }),
        };
        if let Ok(existing) = self.inner.state.lock()
            && let Ok(dst) = inner_clone.state.get_mut()
        {
            dst.artifacts = existing.artifacts.clone();
            dst.projects = existing.projects.clone();
            dst.checkpoints = existing.checkpoints.clone();
            dst.provider_jobs = existing.provider_jobs.clone();
            dst.approval_replay = existing.approval_replay.clone();
        }
        Self {
            inner: Arc::new(inner_clone),
        }
    }

    /// Registers a validated [`MediaProject`] scoped under `tenant_id` (`INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if `tenant_id` mismatches `project.tenant_id` or validation fails.
    pub fn register_project(
        &self,
        tenant_id: &str,
        project: MediaProject,
    ) -> Result<(), MediaError> {
        require_tenant(tenant_id)?;
        project.validate()?;
        if project.tenant_id != tenant_id {
            return Err(MediaError::Forbidden(
                "project.tenant_id does not match registration tenant (INV-09)".to_owned(),
            ));
        }
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        guard
            .projects
            .insert((tenant_id.to_owned(), project.project_id.clone()), project);
        Ok(())
    }

    /// Registers a validated [`ArtifactRef`] scoped under `tenant_id` with TTL tracking (`MED-003`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if validation or capacity checks fail.
    pub fn register_artifact(
        &self,
        tenant_id: &str,
        artifact: ArtifactRef,
        created_at_unix_secs: u64,
    ) -> Result<(), MediaError> {
        let now = now_unix_secs_u64();
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        guard
            .artifacts
            .insert(tenant_id, artifact, created_at_unix_secs, now)
    }

    /// Pre-seeds a resumable scene checkpoint record inside `tenant_id` (useful for tests & recovery, `MED-004`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if checkpoint validation fails.
    pub fn seed_checkpoint(
        &self,
        tenant_id: &str,
        checkpoint: MediaProgressCheckpoint,
        scene_artifacts: BTreeMap<String, ArtifactRef>,
    ) -> Result<(), MediaError> {
        require_tenant(tenant_id)?;
        checkpoint.validate()?;
        for art in scene_artifacts.values() {
            art.validate()?;
        }
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        let bucket = guard.checkpoints.entry(tenant_id.to_owned()).or_default();
        if !bucket.contains_key(&checkpoint.job_id)
            && bucket.len() >= MAX_CHECKPOINTS_PER_TENANT
            && let Some(oldest) = bucket.keys().next().cloned()
        {
            bucket.remove(&oldest);
        }
        bucket.insert(
            checkpoint.job_id.clone(),
            CheckpointRecord {
                scene_artifacts,
                last_checkpoint: checkpoint,
            },
        );
        Ok(())
    }

    /// Returns the validated [`CostBudgetCap`].
    #[must_use]
    pub fn cost_cap(&self) -> CostBudgetCap {
        self.inner.cost_cap
    }

    /// Returns the underlying [`SandboxedMediaRunner`].
    #[must_use]
    pub fn runner(&self) -> &SandboxedMediaRunner {
        &self.inner.runner
    }

    fn get_project(&self, tenant_id: &str, project_id: &str) -> Result<MediaProject, MediaError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        guard
            .projects
            .get(&(tenant_id.to_owned(), project_id.to_owned()))
            .cloned()
            .ok_or_else(|| MediaError::NotFound(format!("project `{project_id}` not found")))
    }

    fn lookup_artifact_created_at(
        &self,
        tenant_id: &str,
        artifact_id: &str,
        now_u64: u64,
    ) -> Result<StoredArtifact, MediaError> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        guard.artifacts.get(tenant_id, artifact_id, now_u64)
    }

    fn resolve_registered_artifact(
        &self,
        tenant_id: &str,
        args: &serde_json::Map<String, Value>,
        now_u64: u64,
    ) -> Result<(ArtifactRef, u64), MediaError> {
        let mut art = parse_artifact_arg(args, "artifactRef")?;
        let stored = self.lookup_artifact_created_at(tenant_id, &art.artifact_id, now_u64)?;
        if stored.artifact_ref.uri != art.uri {
            return Err(MediaError::Forbidden(format!(
                "artifact `{}` uri does not match tenant registry (INV-09)",
                art.artifact_id
            )));
        }
        // Always enforce the server-registered TTL, never a caller-extended value (`MED-003`).
        art.ttl_secs = stored.artifact_ref.ttl_secs;
        Ok((art, stored.created_at_unix_secs))
    }

    fn check_and_record_approval_replay(
        &self,
        tenant_id: &str,
        approval_id: &str,
    ) -> Result<(), MediaError> {
        let now = now_unix_secs_i64();
        let ttl = self.inner.max_approval_age_secs.max(60);
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        let bucket = guard
            .approval_replay
            .entry(tenant_id.to_owned())
            .or_default();
        // Prune expired entries first so unexpired approval IDs are never evicted (`M2`, `MED-011`).
        bucket.retain(|_, exp| *exp >= now);
        if bucket.contains_key(approval_id) {
            return Err(MediaError::ApprovalRequired(
                "ApprovalProof approval_id was already consumed (replay rejected)".to_owned(),
            ));
        }
        if bucket.len() >= MAX_REPLAY_IDS_PER_TENANT {
            return Err(MediaError::ApprovalRequired(
                "ApprovalProof replay cache full within validity window (fail closed)".to_owned(),
            ));
        }
        bucket.insert(approval_id.to_owned(), now.saturating_add(ttl));
        Ok(())
    }

    fn load_checkpoint_record(
        &self,
        tenant_id: &str,
        resume: &MediaProgressCheckpoint,
    ) -> Result<CheckpointRecord, MediaError> {
        resume.validate()?;
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        let Some(rec) = guard
            .checkpoints
            .get(tenant_id)
            .and_then(|b| b.get(&resume.job_id))
        else {
            return Err(MediaError::Validation(
                "unknown or forged resume checkpoint token (MED-004)".to_owned(),
            ));
        };
        if !ct_eq(
            rec.last_checkpoint.resume_token.as_bytes(),
            resume.resume_token.as_bytes(),
        ) {
            return Err(MediaError::Validation(
                "unknown or forged resume checkpoint token (MED-004)".to_owned(),
            ));
        }
        Ok(rec.clone())
    }

    fn save_checkpoint(
        &self,
        tenant_id: &str,
        checkpoint: &MediaProgressCheckpoint,
        scene_artifacts: &BTreeMap<String, ArtifactRef>,
    ) -> Result<(), MediaError> {
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        let bucket = guard.checkpoints.entry(tenant_id.to_owned()).or_default();
        if !bucket.contains_key(&checkpoint.job_id)
            && bucket.len() >= MAX_CHECKPOINTS_PER_TENANT
            && let Some(oldest) = bucket.keys().next().cloned()
        {
            bucket.remove(&oldest);
        }
        bucket.insert(
            checkpoint.job_id.clone(),
            CheckpointRecord {
                scene_artifacts: scene_artifacts.clone(),
                last_checkpoint: checkpoint.clone(),
            },
        );
        Ok(())
    }

    fn save_provider_job(
        &self,
        tenant_id: &str,
        record: ProviderJobRecord,
    ) -> Result<(), MediaError> {
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?;
        let bucket = guard.provider_jobs.entry(tenant_id.to_owned()).or_default();
        if !bucket.contains_key(&record.job_id)
            && bucket.len() >= MAX_CHECKPOINTS_PER_TENANT
            && let Some(oldest) = bucket.keys().next().cloned()
        {
            bucket.remove(&oldest);
        }
        bucket.insert(record.job_id.clone(), record);
        Ok(())
    }

    fn redact_err(&self, err: MediaError) -> gap_core::error::NgcErrorInfo {
        let info = err.into_ngc_error();
        let redacted = self.inner.redactor.redact_error_message(info.message());
        let mut out = gap_core::error::NgcErrorInfo::new(info.code, redacted);
        out.retryable = info.retryable;
        out.retry_after_ms = info.retry_after_ms;
        out.details = info.details;
        out
    }

    async fn run_query_op(
        &self,
        op: &str,
        args: &serde_json::Map<String, Value>,
        scope: &CallScope,
    ) -> Result<Vec<Value>, MediaError> {
        require_tenant(&scope.tenant_id)?;
        let tenant = scope.tenant_id.as_str();
        let now_u64 = now_unix_secs_u64();

        match op {
            OP_MEDIA_PROJECT => {
                let project_id = required_str(args, "projectId")?;
                let project = self.get_project(tenant, project_id)?;
                let spotlighted = project.spotlighted(self.inner.trust_tier);
                let val = serde_json::to_value(spotlighted)
                    .map_err(|e| MediaError::Internal(format!("serialize project: {e}")))?;
                Ok(vec![val])
            }
            OP_MEDIA_ESTIMATE_COST => {
                let project_id = required_str(args, "projectId")?;
                let format = match args.get("format").and_then(Value::as_str) {
                    Some(s) => RenderFormat::parse(s)?,
                    None => RenderFormat::Mp4,
                };
                let engine = match args.get("engine").and_then(Value::as_str) {
                    Some(s) => RenderEngine::parse(s)?,
                    None => RenderEngine::Ffmpeg,
                };
                let project = self.get_project(tenant, project_id)?;
                let est = estimate_project_cost(&project, format, engine, self.inner.pricing)?;
                let val = serde_json::to_value(est)
                    .map_err(|e| MediaError::Internal(format!("serialize estimate: {e}")))?;
                Ok(vec![val])
            }
            OP_MEDIA_VERIFY_ARTIFACT => {
                let (art, created_at) = self.resolve_registered_artifact(tenant, args, now_u64)?;
                let verified = verify_artifact_file(
                    self.inner.runner.workspace_root(),
                    &art,
                    self.inner.max_artifact_bytes,
                    Some(now_u64),
                    Some(created_at),
                )?;
                let val = serde_json::to_value(verified)
                    .map_err(|e| MediaError::Internal(format!("serialize verified: {e}")))?;
                Ok(vec![val])
            }
            OP_MEDIA_PROBE => {
                let (art, _created_at) = self.resolve_registered_artifact(tenant, args, now_u64)?;
                let probed = self.inner.runner.probe(&art, &scope.cancel).await?;
                let val = serde_json::to_value(probed)
                    .map_err(|e| MediaError::Internal(format!("serialize probed ref: {e}")))?;
                Ok(vec![val])
            }
            OP_MEDIA_EXTRACT_FRAMES => {
                let (art, _created_at) = self.resolve_registered_artifact(tenant, args, now_u64)?;
                let timestamps = parse_timestamps_arg(args, "timestampsMs")?;
                let out_dir = format!("frames/{}", sanitize_tenant_segment(tenant));
                let frames = self
                    .inner
                    .runner
                    .extract_frames(&art, &timestamps, &out_dir, &scope.cancel)
                    .await?;
                let mut rows = Vec::with_capacity(frames.len());
                for frame in frames {
                    rows.push(
                        serde_json::to_value(frame)
                            .map_err(|e| MediaError::Internal(format!("serialize frame: {e}")))?,
                    );
                }
                Ok(rows)
            }
            OP_MEDIA_EXPORT_OTIO => {
                let project_id = required_str(args, "projectId")?;
                let project = self.get_project(tenant, project_id)?;
                let otio = export_otio_v1(&project)?;
                Ok(vec![otio])
            }
            OP_MEDIA_LIST_PROVIDERS => {
                let rows = self
                    .inner
                    .providers
                    .values()
                    .map(|p| {
                        json!({
                            "id": p.id(),
                            "kind": p.kind(),
                            "cost_per_second_micros": p.cost_per_second_micros(),
                            "max_poll_attempts": p.max_poll_attempts(),
                        })
                    })
                    .collect();
                Ok(rows)
            }
            OP_MEDIA_JOB_STATUS => {
                let job_id = required_str(args, "jobId")?;
                let rec = self
                    .inner
                    .state
                    .lock()
                    .map_err(|_| MediaError::Internal("media state mutex poisoned".to_owned()))?
                    .provider_jobs
                    .get(tenant)
                    .and_then(|b| b.get(job_id))
                    .cloned()
                    .ok_or_else(|| {
                        MediaError::NotFound(format!("media job `{job_id}` not found"))
                    })?;
                let val = serde_json::to_value(rec)
                    .map_err(|e| MediaError::Internal(format!("serialize media job: {e}")))?;
                Ok(vec![val])
            }
            OP_MEDIA_GENERATE_CLIP => Err(MediaError::Forbidden(
                "media_generate_clip must be invoked via Connector::mutate (MED-011)".to_owned(),
            )),
            other => Err(MediaError::NotFound(format!(
                "unknown media query operation `{other}`"
            ))),
        }
    }

    async fn run_mutate_op(
        &self,
        request: MutateRequest,
        scope: &CallScope,
    ) -> Result<MutateResponse, MediaError> {
        require_tenant(&scope.tenant_id)?;
        let tenant = scope.tenant_id.as_str();
        let args = extract_struct_map(request.arguments.as_ref())?;

        match request.operation.as_str() {
            OP_MEDIA_IMPORT_OTIO => {
                let otio_val = args.get("otioJson").ok_or_else(|| {
                    MediaError::Validation("missing `otioJson` argument".to_owned())
                })?;
                let project = import_otio_v1(otio_val, Some(tenant))?;
                let timeline_hash = hex_encode(&project.timeline_hash());
                if !request.dry_run {
                    self.register_project(tenant, project.clone())?;
                }
                let result = json!({
                    "projectId": project.project_id,
                    "tenantId": project.tenant_id,
                    "sequenceCount": project.sequences.len(),
                    "timelineHash": timeline_hash,
                    "dryRun": request.dry_run,
                });
                wrap_mutate_response(result, request.dry_run)
            }
            OP_MEDIA_RENDER_TIMELINE => {
                let project_id = required_str(&args, "projectId")?;
                let format_raw = required_str(&args, "format")?;
                let format = RenderFormat::parse(format_raw)?;
                let engine = match args.get("engine").and_then(Value::as_str) {
                    Some(s) => RenderEngine::parse(s)?,
                    None => RenderEngine::Ffmpeg,
                };
                let arg_dry_run = args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
                let dry_run = request.dry_run || arg_dry_run;

                let resume_cp: Option<MediaProgressCheckpoint> = match args.get("resumeCheckpoint")
                {
                    Some(Value::Null) | None => None,
                    Some(v) => Some(serde_json::from_value(v.clone()).map_err(|err| {
                        MediaError::Validation(format!("invalid resumeCheckpoint: {err}"))
                    })?),
                };

                let project = self.get_project(tenant, project_id)?;
                let resume_record = match resume_cp.as_ref() {
                    Some(cp) => Some(self.load_checkpoint_record(tenant, cp)?),
                    None => None,
                };
                let estimate = estimate_project_cost(&project, format, engine, self.inner.pricing)?;
                let timeline_hash = project.timeline_hash();

                // Account for cumulative cost strictly from server-stored checkpoint (`MED-005`).
                let prior_spent = resume_record
                    .as_ref()
                    .map_or(0_u64, |r| r.last_checkpoint.cost_spent_micros);
                let cumulative_cost = prior_spent
                    .checked_add(estimate.estimated_cost_micros)
                    .ok_or_else(|| {
                        MediaError::BudgetExceeded("cumulative cost overflow".to_owned())
                    })?;

                if dry_run {
                    let cap_ok = self.inner.cost_cap.check_cost(cumulative_cost);
                    let result = json!({
                        "dryRun": true,
                        "projectId": project.project_id,
                        "timelineHash": estimate.timeline_hash,
                        "format": format,
                        "engine": engine,
                        "estimated_cost_micros": estimate.estimated_cost_micros,
                        "cumulative_cost_micros": cumulative_cost,
                        "max_cost_micros": self.inner.cost_cap.max_cost_micros,
                        "require_approval_above_micros": self.inner.cost_cap.require_approval_above_micros,
                        "scene_costs_micros": estimate.scene_costs_micros,
                        "withinBudget": cap_ok.is_ok(),
                        "requiresApproval": matches!(cap_ok, Ok(gap_core::artifact::CostGateDecision::RequiresApproval)),
                    });
                    return wrap_mutate_response(result, true);
                }

                // Parse approval proof from either proto field or GraphQL arg (reject conflicts).
                let proto_proof = request
                    .approval
                    .as_ref()
                    .map(MediaApprovalProof::from_proto)
                    .transpose()?;
                let arg_proof: Option<MediaApprovalProof> = match args.get("approvalProof") {
                    Some(Value::Null) | None => None,
                    Some(v) => Some(serde_json::from_value(v.clone()).map_err(|err| {
                        MediaError::ApprovalRequired(format!("invalid approvalProof: {err}"))
                    })?),
                };
                if let (Some(a), Some(b)) = (&proto_proof, &arg_proof)
                    && a != b
                {
                    return Err(MediaError::ApprovalRequired(
                        "conflicting ApprovalProof supplied in request and arguments".to_owned(),
                    ));
                }
                let effective_proof = proto_proof.as_ref().or(arg_proof.as_ref());

                let gate = enforce_cost_gate(
                    &self.inner.cost_cap,
                    tenant,
                    &project.project_id,
                    timeline_hash,
                    cumulative_cost,
                    effective_proof,
                    self.inner.approval_verifying_key.as_ref(),
                    self.inner.max_approval_age_secs,
                    now_unix_secs_i64(),
                )?;

                if let CostGateOutcome::ApprovedWithProof {
                    ref approval_id, ..
                } = gate
                {
                    self.check_and_record_approval_replay(tenant, approval_id)?;
                }

                let (server_cp, existing_scenes, job_id) = match resume_record {
                    Some(rec) => (
                        Some(rec.last_checkpoint.clone()),
                        rec.scene_artifacts,
                        rec.last_checkpoint.job_id,
                    ),
                    None => (
                        None,
                        BTreeMap::new(),
                        format!(
                            "job-{}-{}",
                            project.project_id,
                            &estimate.timeline_hash[..12]
                        ),
                    ),
                };

                let outcome = self
                    .inner
                    .runner
                    .render_timeline(
                        &project,
                        format,
                        engine,
                        &job_id,
                        server_cp.as_ref(),
                        &existing_scenes,
                        &estimate.scene_costs_micros,
                        &scope.cancel,
                    )
                    .await?;

                self.save_checkpoint(tenant, &outcome.final_checkpoint, &outcome.scene_artifacts)?;
                let _ =
                    self.register_artifact(tenant, outcome.artifact.clone(), now_unix_secs_u64());

                let result = json!({
                    "dryRun": false,
                    "artifact": outcome.artifact,
                    "skippedScenes": outcome.skipped_scenes,
                    "renderedScenes": outcome.rendered_scenes,
                    "checkpoints": outcome.checkpoints,
                    "finalCheckpoint": outcome.final_checkpoint,
                    "estimated_cost_micros": estimate.estimated_cost_micros,
                    "cost_spent_micros": outcome.cost_spent_micros,
                    "approvalGate": gate,
                });
                wrap_mutate_response(result, false)
            }
            OP_MEDIA_GENERATE_CLIP => {
                let provider_id = required_str(&args, "providerId")?;
                let prompt = required_str(&args, "prompt")?;
                let duration_secs = args
                    .get("durationSecs")
                    .and_then(Value::as_u64)
                    .filter(|d| (1..=300).contains(d))
                    .ok_or_else(|| {
                        MediaError::Validation(
                            "durationSecs must be an integer within 1..=300".to_owned(),
                        )
                    })?;
                let aspect_ratio = args
                    .get("aspectRatio")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let workflow_json = args.get("workflowJson").cloned().filter(|v| !v.is_null());
                let dry_run =
                    request.dry_run || args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
                let provider = self
                    .inner
                    .providers
                    .get(provider_id)
                    .cloned()
                    .ok_or_else(|| {
                        MediaError::NotFound(format!(
                            "media provider `{provider_id}` is not configured"
                        ))
                    })?;

                let resume_cp: Option<MediaProgressCheckpoint> = match args.get("resumeCheckpoint")
                {
                    Some(Value::Null) | None => None,
                    Some(v) => Some(serde_json::from_value(v.clone()).map_err(|err| {
                        MediaError::Validation(format!("invalid resumeCheckpoint: {err}"))
                    })?),
                };
                let prior_job = match resume_cp.as_ref() {
                    Some(cp) => {
                        let rec = self.load_checkpoint_record(tenant, cp)?;
                        let job_rec = self
                            .inner
                            .state
                            .lock()
                            .map_err(|_| {
                                MediaError::Internal("media state mutex poisoned".to_owned())
                            })?
                            .provider_jobs
                            .get(tenant)
                            .and_then(|b| b.get(&rec.last_checkpoint.job_id))
                            .cloned();
                        Some((rec.last_checkpoint, job_rec))
                    }
                    None => None,
                };

                let estimated_cost = provider
                    .cost_per_second_micros()
                    .checked_mul(duration_secs)
                    .ok_or_else(|| {
                        MediaError::BudgetExceeded("cost estimate overflow".to_owned())
                    })?;
                let prior_spent = prior_job
                    .as_ref()
                    .map_or(0_u64, |(cp, _)| cp.cost_spent_micros);
                let cumulative_cost = prior_spent.checked_add(estimated_cost).ok_or_else(|| {
                    MediaError::BudgetExceeded("cumulative cost overflow".to_owned())
                })?;

                if dry_run {
                    let cap_ok = self.inner.cost_cap.check_cost(cumulative_cost);
                    return wrap_mutate_response(
                        json!({
                            "dryRun": true,
                            "providerId": provider.id(),
                            "kind": provider.kind(),
                            "estimated_cost_micros": estimated_cost,
                            "cumulative_cost_micros": cumulative_cost,
                            "max_cost_micros": self.inner.cost_cap.max_cost_micros,
                            "require_approval_above_micros": self.inner.cost_cap.require_approval_above_micros,
                            "withinBudget": cap_ok.is_ok(),
                            "requiresApproval": matches!(cap_ok, Ok(gap_core::artifact::CostGateDecision::RequiresApproval)),
                        }),
                        true,
                    );
                }

                let mut req_preimage = Vec::new();
                req_preimage.extend_from_slice(provider_id.as_bytes());
                req_preimage.push(0);
                req_preimage.extend_from_slice(prompt.as_bytes());
                req_preimage.push(0);
                req_preimage.extend_from_slice(duration_secs.to_string().as_bytes());
                req_preimage.push(0);
                req_preimage.extend_from_slice(aspect_ratio.as_deref().unwrap_or("").as_bytes());
                req_preimage.push(0);
                // Bind canonicalized `workflow_json` (distinguishing None vs Some) into ApprovalProof digest (`H3`).
                match workflow_json.as_ref() {
                    None => req_preimage.push(0),
                    Some(wf) => {
                        req_preimage.push(1);
                        encode_canonical_json(wf, &mut req_preimage);
                    }
                }
                let req_hash = blake3_hash(&req_preimage);
                let proto_proof = request
                    .approval
                    .as_ref()
                    .map(MediaApprovalProof::from_proto)
                    .transpose()?;
                let arg_proof: Option<MediaApprovalProof> = match args.get("approvalProof") {
                    Some(Value::Null) | None => None,
                    Some(v) => Some(serde_json::from_value(v.clone()).map_err(|err| {
                        MediaError::ApprovalRequired(format!("invalid approvalProof: {err}"))
                    })?),
                };
                if let (Some(a), Some(b)) = (&proto_proof, &arg_proof)
                    && a != b
                {
                    return Err(MediaError::ApprovalRequired(
                        "conflicting ApprovalProof supplied".to_owned(),
                    ));
                }
                let gate = enforce_cost_gate(
                    &self.inner.cost_cap,
                    tenant,
                    provider_id,
                    req_hash,
                    cumulative_cost,
                    proto_proof.as_ref().or(arg_proof.as_ref()),
                    self.inner.approval_verifying_key.as_ref(),
                    self.inner.max_approval_age_secs,
                    now_unix_secs_i64(),
                )?;
                if let CostGateOutcome::ApprovedWithProof {
                    ref approval_id, ..
                } = gate
                {
                    self.check_and_record_approval_replay(tenant, approval_id)?;
                }

                let idem = request
                    .ctx
                    .as_ref()
                    .map_or("", |c| c.idempotency_key.trim())
                    .to_owned();
                let (job_id, remote_job_id, resume_token) =
                    if let Some((cp, Some(existing))) = prior_job {
                        if existing.provider_id != provider_id {
                            return Err(MediaError::Forbidden(
                                "resumeCheckpoint provider mismatch (M3, MED-011)".to_owned(),
                            ));
                        }
                        (cp.job_id, existing.remote_job_id, cp.resume_token)
                    } else {
                        let jid = format!("gen-{}-{}", provider_id, &hex_encode(&req_hash)[..12]);
                        let token = hex_encode(&blake3_hash(
                            format!("{tenant}\0{jid}\0{}", now_unix_secs_u64()).as_bytes(),
                        ))[..32]
                            .to_owned();
                        let handle = provider
                            .submit_job(&ProviderJobRequest {
                                prompt: prompt.to_owned(),
                                duration_secs,
                                aspect_ratio,
                                workflow_json,
                                idempotency_key: if idem.is_empty() { jid.clone() } else { idem },
                            })
                            .await?;
                        (jid, handle.remote_job_id, token)
                    };

                let mut last_cp = MediaProgressCheckpoint {
                    job_id: job_id.clone(),
                    stage: MediaStage::Rendering,
                    completed_units: 0,
                    total_units: Some(u64::from(provider.max_poll_attempts())),
                    last_artifact_id: None,
                    resume_token,
                    cost_spent_micros: cumulative_cost,
                };
                self.save_checkpoint(tenant, &last_cp, &BTreeMap::new())?;
                self.save_provider_job(
                    tenant,
                    ProviderJobRecord {
                        job_id: job_id.clone(),
                        provider_id: provider_id.to_owned(),
                        remote_job_id: remote_job_id.clone(),
                        status: "running".to_owned(),
                        artifact: None,
                        error: None,
                        cost_spent_micros: cumulative_cost,
                        checkpoint: last_cp.clone(),
                    },
                )?;

                for attempt in 1..=provider.max_poll_attempts() {
                    if scope.cancel.is_cancelled() {
                        let _ = provider.cancel_job(&remote_job_id).await;
                        last_cp.stage = MediaStage::Cancelled;
                        let _ = self.save_checkpoint(tenant, &last_cp, &BTreeMap::new());
                        let _ = self.save_provider_job(
                            tenant,
                            ProviderJobRecord {
                                job_id: job_id.clone(),
                                provider_id: provider_id.to_owned(),
                                remote_job_id,
                                status: "cancelled".to_owned(),
                                artifact: None,
                                error: None,
                                cost_spent_micros: cumulative_cost,
                                checkpoint: last_cp.clone(),
                            },
                        );
                        return wrap_mutate_response(
                            json!({
                                "dryRun": false,
                                "jobId": job_id,
                                "status": "cancelled",
                                "checkpoint": last_cp,
                            }),
                            false,
                        );
                    }
                    match provider.poll_job(&remote_job_id).await? {
                        ProviderJobState::Queued | ProviderJobState::Running { .. } => {
                            last_cp.completed_units = u64::from(attempt);
                            let _ = self.save_checkpoint(tenant, &last_cp, &BTreeMap::new());
                            if attempt < provider.max_poll_attempts() {
                                tokio::select! {
                                    () = tokio::time::sleep(provider.poll_interval()) => {}
                                    () = scope.cancel.cancelled() => {
                                        continue;
                                    }
                                }
                            }
                        }
                        ProviderJobState::Cancelled => {
                            last_cp.stage = MediaStage::Cancelled;
                            self.save_checkpoint(tenant, &last_cp, &BTreeMap::new())?;
                            self.save_provider_job(
                                tenant,
                                ProviderJobRecord {
                                    job_id: job_id.clone(),
                                    provider_id: provider_id.to_owned(),
                                    remote_job_id,
                                    status: "cancelled".to_owned(),
                                    artifact: None,
                                    error: None,
                                    cost_spent_micros: cumulative_cost,
                                    checkpoint: last_cp.clone(),
                                },
                            )?;
                            return wrap_mutate_response(
                                json!({
                                    "dryRun": false,
                                    "jobId": job_id,
                                    "status": "cancelled",
                                    "checkpoint": last_cp,
                                }),
                                false,
                            );
                        }
                        ProviderJobState::Failed { reason } => {
                            let safe_reason = spotlight_text(
                                self.inner.trust_tier,
                                provider_id,
                                &self.inner.redactor.redact_error_message(&reason),
                            );
                            last_cp.stage = MediaStage::Failed;
                            self.save_checkpoint(tenant, &last_cp, &BTreeMap::new())?;
                            self.save_provider_job(
                                tenant,
                                ProviderJobRecord {
                                    job_id: job_id.clone(),
                                    provider_id: provider_id.to_owned(),
                                    remote_job_id,
                                    status: "failed".to_owned(),
                                    artifact: None,
                                    error: Some(safe_reason.clone()),
                                    cost_spent_micros: cumulative_cost,
                                    checkpoint: last_cp.clone(),
                                },
                            )?;
                            return Err(MediaError::EngineFailed(format!(
                                "provider job `{job_id}` failed: {safe_reason}"
                            )));
                        }
                        ProviderJobState::Succeeded {
                            download_url,
                            mime_hint,
                            cost_spent_micros,
                        } => {
                            let (bytes, hdr_mime) = provider.download_media(&download_url).await?;
                            if u64::try_from(bytes.len()).unwrap_or(u64::MAX)
                                > self.inner.max_artifact_bytes
                            {
                                return Err(MediaError::BudgetExceeded(
                                    "downloaded provider artifact exceeds max_artifact_bytes (MED-013)"
                                        .to_owned(),
                                ));
                            }
                            let detected = detect_mime_from_bytes(&bytes);
                            let Some(detected_mime) = detected else {
                                return Err(MediaError::Validation(
                                    "downloaded provider artifact failed magic-byte MIME verification (MED-013)"
                                        .to_owned(),
                                ));
                            };
                            let claimed = mime_hint
                                .or(hdr_mime)
                                .unwrap_or_else(|| detected_mime.to_owned());
                            if !mime_types_compatible(&claimed, detected_mime) {
                                return Err(MediaError::Validation(format!(
                                    "provider artifact MIME mismatch: claimed `{claimed}`, detected `{detected_mime}` (MED-013)"
                                )));
                            }
                            let ext = ext_for_mime(detected_mime);
                            let tenant_seg = sanitize_tenant_segment(tenant);
                            let digest = hex_encode(&blake3_hash(&bytes));
                            let rel_dir = self
                                .inner
                                .runner
                                .workspace_root()
                                .join("renders")
                                .join(&tenant_seg);
                            tokio::fs::create_dir_all(&rel_dir).await.map_err(|e| {
                                MediaError::Internal(format!("create render dir: {e}"))
                            })?;
                            let out_path =
                                rel_dir.join(format!("{job_id}-{}.{ext}", &digest[..12]));
                            write_file_atomic_exclusive(&out_path, &bytes)?;
                            let artifact = compute_artifact_ref(
                                self.inner.runner.workspace_root(),
                                job_id.clone(),
                                &out_path,
                                detected_mime,
                                None,
                                None,
                                None,
                                None,
                                self.inner.default_ttl_secs,
                                self.inner.trust_tier,
                                self.inner.max_artifact_bytes,
                            )?;
                            self.register_artifact(tenant, artifact.clone(), now_unix_secs_u64())?;
                            let reported_spend = cost_spent_micros.unwrap_or(0);
                            let final_spend = cumulative_cost.max(reported_spend);
                            last_cp.stage = MediaStage::Completed;
                            last_cp.completed_units =
                                last_cp.total_units.unwrap_or(u64::from(attempt));
                            last_cp.last_artifact_id = Some(artifact.artifact_id.clone());
                            last_cp.cost_spent_micros = final_spend;
                            self.save_checkpoint(tenant, &last_cp, &BTreeMap::new())?;
                            self.save_provider_job(
                                tenant,
                                ProviderJobRecord {
                                    job_id: job_id.clone(),
                                    provider_id: provider_id.to_owned(),
                                    remote_job_id,
                                    status: "succeeded".to_owned(),
                                    artifact: Some(artifact.clone()),
                                    error: None,
                                    cost_spent_micros: final_spend,
                                    checkpoint: last_cp.clone(),
                                },
                            )?;
                            return wrap_mutate_response(
                                json!({
                                    "dryRun": false,
                                    "jobId": job_id,
                                    "providerId": provider_id,
                                    "status": "succeeded",
                                    "artifact": artifact,
                                    "cost_spent_micros": final_spend,
                                    "checkpoint": last_cp,
                                    "approvalGate": gate,
                                }),
                                false,
                            );
                        }
                    }
                }
                last_cp.stage = MediaStage::Rendering;
                self.save_checkpoint(tenant, &last_cp, &BTreeMap::new())?;
                wrap_mutate_response(
                    json!({
                        "dryRun": false,
                        "jobId": job_id,
                        "providerId": provider_id,
                        "status": "running",
                        "checkpoint": last_cp,
                    }),
                    false,
                )
            }
            other => Err(MediaError::NotFound(format!(
                "unknown media mutation operation `{other}`"
            ))),
        }
    }
}

impl Connector for MediaConnector {
    fn describe(
        &self,
        request: DescribeRequest,
        _scope: CallScope,
    ) -> impl Future<Output = NgcResult<DescribeResponse>> + Send {
        let inner = Arc::clone(&self.inner);
        async move {
            if !request.known_spec_hash.is_empty()
                && ct_eq(
                    request.known_spec_hash.as_bytes(),
                    inner.spec_hash.as_bytes(),
                )
            {
                return Ok(DescribeResponse {
                    not_modified: true,
                    description: None,
                });
            }
            let trust_str = trust_label(inner.trust_tier).to_owned();
            let make_ann = || {
                let mut ann = HashMap::new();
                ann.insert("gap.protocol".to_owned(), MEDIA_PROTOCOL_TAG.to_owned());
                ann.insert("gap.trust".to_owned(), trust_str.clone());
                ann.insert(
                    "gap.untrusted".to_owned(),
                    (!matches!(inner.trust_tier, TrustTier::T0)).to_string(),
                );
                ann
            };
            let op_desc = |name: &str, kind: OpKind, desc: &str, se: SideEffectHint, idem: bool| {
                OperationDescriptor {
                    name: name.to_owned(),
                    kind: kind as i32,
                    description: desc.to_owned(),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: se as i32,
                    idempotent_hint: idem,
                    supports_dry_run: kind == OpKind::Mutation,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: make_ann(),
                }
            };
            let operations = vec![
                op_desc(
                    OP_MEDIA_PROJECT,
                    OpKind::Query,
                    "Read a tenant-scoped MediaProject timeline with spotlighted untrusted metadata.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_ESTIMATE_COST,
                    OpKind::Query,
                    "Compute deterministic render cost_micros and timeline BLAKE3 hash.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_VERIFY_ARTIFACT,
                    OpKind::Query,
                    "Verify BLAKE3 digest, exact byte size, workspace containment, and magic-byte MIME.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_PROBE,
                    OpKind::Query,
                    "Probe verified media artifact metadata via sandboxed ffprobe.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_EXTRACT_FRAMES,
                    OpKind::Query,
                    "Extract bounded PNG keyframes via sandboxed ffmpeg.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_EXPORT_OTIO,
                    OpKind::Query,
                    "Export a validated MediaProject to lossless OTIO v1 JSON.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_IMPORT_OTIO,
                    OpKind::Mutation,
                    "Import and strictly validate an OTIO v1 JSON timeline document.",
                    SideEffectHint::SeReversible,
                    true,
                ),
                op_desc(
                    OP_MEDIA_RENDER_TIMELINE,
                    OpKind::Mutation,
                    "Render timeline via sandboxed ffmpeg/remotion with Cedar cost-cap, Ed25519 approval, and checkpoint resume.",
                    SideEffectHint::SeReversible,
                    false,
                ),
                op_desc(
                    OP_MEDIA_LIST_PROVIDERS,
                    OpKind::Query,
                    "List configured AI video/film generation providers (ComfyUI, Veo, Kling, OmniStudio).",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_JOB_STATUS,
                    OpKind::Query,
                    "Read tenant-scoped generative media job status and verified ArtifactRef.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_MEDIA_GENERATE_CLIP,
                    OpKind::Mutation,
                    "Generate a video clip via a configured provider with pre-dispatch cost-cap and approval gates.",
                    SideEffectHint::SeReversible,
                    false,
                ),
            ];
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: inner.connector_id.clone(),
                    connector_version: inner.connector_version.clone(),
                    ngc_version: NGC_WIRE_VERSION.to_owned(),
                    protocol: Protocol::Custom as i32,
                    spec_hash: inner.spec_hash.clone(),
                    capabilities: Some(Capabilities {
                        dry_run: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: None,
                    schema_sdl: SCHEMA_SDL.to_owned(),
                    operations,
                    meta: None,
                    auth: None,
                }),
            })
        }
    }

    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send {
        let this = self.clone();
        async move {
            let op = request.operation.clone();
            let args =
                extract_struct_map(request.arguments.as_ref()).map_err(|e| this.redact_err(e))?;
            let rows = this
                .run_query_op(&op, &args, &scope)
                .await
                .map_err(|e| this.redact_err(e))?;
            let wrapper = json!({ "rows": rows });
            let chunk: RowSetChunk = from_json_str(&wrapper.to_string())?;
            let single_set = VariableSet {
                index: 0,
                values: request.arguments,
            };
            let run = foreach(
                vec![single_set],
                ForeachConfig::new(1, 1),
                &scope,
                move |_| std::future::ready(Ok(vec![Ok(chunk.rows.clone())])),
            )?;
            Ok(run.into_query_stream())
        }
    }

    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<MutateResponse>> + Send {
        let this = self.clone();
        async move {
            this.run_mutate_op(request, &scope)
                .await
                .map_err(|e| this.redact_err(e))
        }
    }

    fn health(
        &self,
        _request: HealthRequest,
        _scope: CallScope,
    ) -> impl Future<Output = NgcResult<HealthResponse>> + Send {
        let inner = Arc::clone(&self.inner);
        async move {
            let (ffmpeg, ffprobe, remotion) = inner.runner.binary_availability();
            let details_json = json!({
                "protocol": MEDIA_PROTOCOL_TAG,
                "ffmpeg_available": ffmpeg,
                "ffprobe_available": ffprobe,
                "remotion_available": remotion,
                "active_jobs": inner.runner.active_jobs(),
            });
            let details = from_json_str::<prost_types::Struct>(&details_json.to_string()).ok();
            Ok(HealthResponse {
                status: ServingStatus::Serving as i32,
                version: NGC_WIRE_VERSION.to_owned(),
                details,
            })
        }
    }
}

fn require_tenant(tenant_id: &str) -> Result<(), MediaError> {
    if tenant_id.trim().is_empty() || tenant_id.chars().any(char::is_control) {
        return Err(MediaError::Validation(
            "tenant_id must be non-empty without control chars (INV-09)".to_owned(),
        ));
    }
    Ok(())
}

fn required_str<'a>(
    args: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, MediaError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            MediaError::Validation(format!("missing or invalid string argument `{key}`"))
        })
}

fn parse_artifact_arg(
    args: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<ArtifactRef, MediaError> {
    let val = args
        .get(key)
        .ok_or_else(|| MediaError::Validation(format!("missing `{key}` argument")))?;
    serde_json::from_value(val.clone())
        .map_err(|err| MediaError::Validation(format!("invalid `{key}` ArtifactRef: {err}")))
}

fn parse_timestamps_arg(
    args: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Vec<u64>, MediaError> {
    let arr = args
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| MediaError::Validation(format!("missing `{key}` array argument")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(ts) = item.as_u64() else {
            return Err(MediaError::Validation(format!(
                "`{key}` entries must be non-negative integers"
            )));
        };
        out.push(ts);
    }
    Ok(out)
}

fn normalize_integral_floats(val: Value) -> Value {
    const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;
    match val {
        Value::Number(n) => {
            if n.is_u64() || n.is_i64() {
                return Value::Number(n);
            }
            if let Some(f) = n.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && f.abs() <= MAX_EXACT_F64_INT
            {
                if f >= 0.0 {
                    return Value::Number(serde_json::Number::from(f as u64));
                }
                return Value::Number(serde_json::Number::from(f as i64));
            }
            Value::Number(n)
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(normalize_integral_floats).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, normalize_integral_floats(v)))
                .collect(),
        ),
        other => other,
    }
}

fn extract_struct_map(
    st: Option<&prost_types::Struct>,
) -> Result<serde_json::Map<String, Value>, MediaError> {
    let Some(s) = st else {
        return Ok(serde_json::Map::new());
    };
    let json_str = to_json_string(s).map_err(|err| {
        MediaError::Validation(format!("invalid arguments struct: {}", err.message()))
    })?;
    match serde_json::from_str::<Value>(&json_str) {
        Ok(Value::Object(map)) => match normalize_integral_floats(Value::Object(map)) {
            Value::Object(norm) => Ok(norm),
            _ => Ok(serde_json::Map::new()),
        },
        Ok(_) => Err(MediaError::Validation(
            "operation arguments must be a JSON object".to_owned(),
        )),
        Err(err) => Err(MediaError::Validation(format!(
            "failed to decode arguments JSON: {err}"
        ))),
    }
}

fn wrap_mutate_response(result_val: Value, dry_run: bool) -> Result<MutateResponse, MediaError> {
    let wrapper = json!({ "result": result_val });
    let mut resp: MutateResponse = from_json_str(&wrapper.to_string())
        .map_err(|err| MediaError::Internal(format!("encode MutateResponse: {}", err.message())))?;
    resp.outcome = if dry_run {
        MutationOutcome::OutcomeDryRun as i32
    } else {
        MutationOutcome::OutcomeApplied as i32
    };
    Ok(resp)
}

fn trust_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

fn encode_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            if let Ok(enc) = serde_json::to_vec(s) {
                out.extend_from_slice(&enc);
            }
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(obj) => {
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                if let Ok(enc) = serde_json::to_vec(k) {
                    out.extend_from_slice(&enc);
                }
                out.push(b':');
                if let Some(v) = obj.get(*k) {
                    encode_canonical_json(v, out);
                }
            }
            out.push(b'}');
        }
    }
}

fn write_file_atomic_exclusive(target: &std::path::Path, bytes: &[u8]) -> Result<(), MediaError> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let parent = target
        .parent()
        .ok_or_else(|| MediaError::Internal("artifact path missing parent".to_owned()))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = parent.join(format!(".{fname}.{pid}.{seq}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| MediaError::Internal(format!("create artifact tmp: {e}")))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MediaError::Internal(format!("write artifact tmp: {e}")));
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MediaError::Internal(format!("commit artifact: {e}")));
    }
    Ok(())
}

fn now_unix_secs_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| d.as_secs())
}

fn now_unix_secs_i64() -> i64 {
    i64::try_from(now_unix_secs_u64()).unwrap_or(i64::MAX)
}

fn ext_for_mime(mime: &str) -> &'static str {
    match mime {
        "video/mp4" => "mp4",
        "video/quicktime" => "mov",
        "video/webm" => "webm",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "audio/wav" | "audio/x-wav" => "wav",
        "audio/mpeg" => "mp3",
        _ => "bin",
    }
}
