//! `ArtifactRef`, resumable async media jobs, and cost-capped timeline graph Native Graph
//! Connector adapter (`L4`, `spec/23-media-artifacts.md`, `MED-001`..`MED-008`, `ADR-064`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod artifact;
pub mod budget;
pub mod connector;
pub mod error;
pub mod providers;
pub mod runner;
pub mod timeline;

/// Canonical `Protocol::Custom` tag for `BranchProtocol::Media` (`MED-006`).
pub const MEDIA_PROTOCOL_TAG: &str = "media";

pub use artifact::{
    DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_ARTIFACTS_PER_TENANT, StoredArtifact,
    TenantArtifactRegistry, VerifiedArtifact, canonicalize_workspace_root, compute_artifact_ref,
    detect_mime_from_bytes, escape_spotlight_tags, mime_compatible_with_extension,
    mime_types_compatible, resolve_contained_path, spotlight_text, verify_artifact_file,
};
pub use budget::{
    CostEstimate, CostGateOutcome, DEFAULT_BASE_RENDER_COST_MICROS,
    DEFAULT_FRAME_EXTRACT_COST_MICROS, DEFAULT_MAX_APPROVAL_AGE_SECS, DEFAULT_PROBE_COST_MICROS,
    DEFAULT_REMOTION_PER_SEC_COST_MICROS, DEFAULT_RENDER_PER_SEC_COST_MICROS,
    DEFAULT_TRANSITION_COST_MICROS, MEDIA_APPROVAL_DOMAIN, MediaApprovalProof, MediaPricing,
    approval_signing_bytes, enforce_cost_gate, estimate_project_cost, sign_media_approval,
};
pub use connector::{
    MEDIA_OPERATIONS, MediaConnector, MediaConnectorConfig, OP_MEDIA_ESTIMATE_COST,
    OP_MEDIA_EXPORT_OTIO, OP_MEDIA_EXTRACT_FRAMES, OP_MEDIA_GENERATE_CLIP, OP_MEDIA_IMPORT_OTIO,
    OP_MEDIA_JOB_STATUS, OP_MEDIA_LIST_PROVIDERS, OP_MEDIA_PROBE, OP_MEDIA_PROJECT,
    OP_MEDIA_RENDER_TIMELINE, OP_MEDIA_VERIFY_ARTIFACT, SCHEMA_SDL,
};
pub use error::MediaError;
pub use providers::{
    DEFAULT_MAX_POLL_ATTEMPTS, DEFAULT_POLL_INTERVAL_MS, DEFAULT_PROVIDER_TIMEOUT_MS,
    MAX_PROVIDER_JSON_BYTES, MediaProvider, ProviderAuth, ProviderJobHandle, ProviderJobRequest,
    ProviderJobState, ProviderRuntimeConfig, build_provider,
};
pub use runner::{
    DEFAULT_MAX_EXTRACT_FRAMES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, RenderEngine,
    RenderFormat, RenderOutcome, SandboxedMediaRunner, validate_binary_path,
};
pub use timeline::{
    Clip, MAX_CAPTION_BYTES, MAX_CLIPS_PER_TRACK, MAX_STORYBOARD_SHOTS, MAX_TITLE_BYTES,
    MAX_TOTAL_CLIPS, MAX_TRACKS, MediaProject, OTIO_SCHEMA_CLIP, OTIO_SCHEMA_EXTERNAL_REF,
    OTIO_SCHEMA_GAP, OTIO_SCHEMA_RATIONAL_TIME, OTIO_SCHEMA_STACK, OTIO_SCHEMA_TIME_RANGE,
    OTIO_SCHEMA_TIMELINE, OTIO_SCHEMA_TRACK, OTIO_SCHEMA_TRANSITION, Sequence, StoryboardShot,
    Track, TrackKind, Transition, TransitionKind, export_otio_v1, import_otio_v1,
};
