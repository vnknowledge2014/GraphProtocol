//! Deterministic cost estimation, Cedar cost-cap enforcement, and Ed25519 `ApprovalProof`
//! verification bound to `(tenant_id, project_id, timeline_hash, estimated_cost_micros)`
//! (`MED-004`, `MED-005`, `INV-04`, `ADR-015`).

use std::collections::BTreeMap;

use gap_core::artifact::{CostBudgetCap, CostGateDecision};
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::authn::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, base64url_decode, base64url_encode, hex_encode,
};
use serde::{Deserialize, Serialize};

use crate::error::MediaError;
use crate::runner::{RenderEngine, RenderFormat};
use crate::timeline::MediaProject;

/// Domain separation prefix for media render Ed25519 approval signatures (`MED-005`).
pub const MEDIA_APPROVAL_DOMAIN: &[u8] = b"gap-media-approval-v1";

/// Default maximum allowed clock skew / age for an approval timestamp (`300` seconds).
pub const DEFAULT_MAX_APPROVAL_AGE_SECS: i64 = 300;

/// Default flat cost for `media_probe` in micro-units.
pub const DEFAULT_PROBE_COST_MICROS: u64 = 1_000;

/// Default per-frame cost for `media_extract_frames` in micro-units.
pub const DEFAULT_FRAME_EXTRACT_COST_MICROS: u64 = 2_500;

/// Default base setup cost for `media_render_timeline` in micro-units.
pub const DEFAULT_BASE_RENDER_COST_MICROS: u64 = 10_000;

/// Default per-second FFmpeg render cost in micro-units.
pub const DEFAULT_RENDER_PER_SEC_COST_MICROS: u64 = 5_000;

/// Default per-second Remotion render cost in micro-units.
pub const DEFAULT_REMOTION_PER_SEC_COST_MICROS: u64 = 15_000;

/// Default transition composition cost in micro-units.
pub const DEFAULT_TRANSITION_COST_MICROS: u64 = 2_000;

/// Deterministic integer micro-unit pricing schedule (`MED-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPricing {
    /// Base render setup cost.
    pub base_render_cost_micros: u64,
    /// Per-second cost for FFmpeg rendering.
    pub ffmpeg_per_sec_micros: u64,
    /// Per-second cost for Remotion rendering.
    pub remotion_per_sec_micros: u64,
    /// Per-transition overhead.
    pub transition_cost_micros: u64,
}

impl Default for MediaPricing {
    fn default() -> Self {
        Self {
            base_render_cost_micros: DEFAULT_BASE_RENDER_COST_MICROS,
            ffmpeg_per_sec_micros: DEFAULT_RENDER_PER_SEC_COST_MICROS,
            remotion_per_sec_micros: DEFAULT_REMOTION_PER_SEC_COST_MICROS,
            transition_cost_micros: DEFAULT_TRANSITION_COST_MICROS,
        }
    }
}

/// Deterministic render cost breakdown returned by `media_estimate_cost` and `dry_run: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostEstimate {
    /// Project identifier.
    pub project_id: String,
    /// Canonical lowercase hex `BLAKE3` hash of the timeline graph.
    pub timeline_hash: String,
    /// Render container format.
    pub format: RenderFormat,
    /// Render engine.
    pub engine: RenderEngine,
    /// Total duration across sequences in milliseconds.
    pub total_duration_ms: u64,
    /// Total clip count across all tracks and sequences.
    pub clip_count: usize,
    /// Total non-cut transition count.
    pub transition_count: usize,
    /// Per-sequence deterministic cost breakdown in micro-units.
    pub scene_costs_micros: BTreeMap<String, u64>,
    /// Total estimated cost in micro-units.
    pub estimated_cost_micros: u64,
}

/// Outcome returned when [`enforce_cost_gate`] permits execution (`MED-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostGateOutcome {
    /// Cost is within `require_approval_above_micros` and `max_cost_micros`.
    Allowed,
    /// Cost exceeded `require_approval_above_micros` and was authorized by a valid Ed25519 proof.
    ApprovedWithProof {
        /// Verified approval identifier (caller records replay guard for live runs).
        approval_id: String,
        /// Approver principal recorded in the signed proof.
        decided_by: String,
    },
}

/// JSON-serializable Ed25519 approval proof accepted on `media_render_timeline` (`MED-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaApprovalProof {
    /// Unique approval event identifier (replay-protected per tenant on live execution).
    pub approval_id: String,
    /// Approver principal identifier.
    pub decided_by: String,
    /// Unix epoch timestamp seconds when approval was granted.
    pub decided_at_secs: i64,
    /// Sub-second nanoseconds component (`0..=999_999_999`).
    #[serde(default)]
    pub decided_at_nanos: i32,
    /// Base64url-encoded (no padding) 64-byte Ed25519 signature over [`approval_signing_bytes`].
    pub signature: String,
}

impl MediaApprovalProof {
    /// Converts a wire [`gap_proto::ngc::v1::ApprovalProof`] into a [`MediaApprovalProof`].
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::ApprovalRequired`] if `decided_at` is missing or nanoseconds are out of bounds.
    pub fn from_proto(proof: &ApprovalProof) -> Result<Self, MediaError> {
        let Some(ts) = proof.decided_at.as_ref() else {
            return Err(MediaError::ApprovalRequired(
                "ApprovalProof must include decided_at timestamp".to_owned(),
            ));
        };
        if !(0..1_000_000_000).contains(&ts.nanos) {
            return Err(MediaError::ApprovalRequired(
                "ApprovalProof decided_at.nanos out of range".to_owned(),
            ));
        }
        Ok(Self {
            approval_id: proof.approval_id.clone(),
            decided_by: proof.decided_by.clone(),
            decided_at_secs: ts.seconds,
            decided_at_nanos: ts.nanos,
            signature: proof.signature.clone(),
        })
    }
}

/// Estimates render cost deterministically using checked integer micro-unit arithmetic (`MED-005`).
///
/// # Errors
///
/// Returns [`MediaError::BudgetExceeded`] on arithmetic overflow or [`MediaError::Validation`]
/// if `project` is invalid.
pub fn estimate_project_cost(
    project: &MediaProject,
    format: RenderFormat,
    engine: RenderEngine,
    pricing: MediaPricing,
) -> Result<CostEstimate, MediaError> {
    project.validate()?;
    let timeline_hash = hex_encode(&project.timeline_hash());
    let per_sec = match engine {
        RenderEngine::Ffmpeg => pricing.ffmpeg_per_sec_micros,
        RenderEngine::Remotion => pricing.remotion_per_sec_micros,
    };
    let format_multiplier = match format {
        RenderFormat::Wav | RenderFormat::Mp3 => 1_u64,
        RenderFormat::Mp4 | RenderFormat::Mov => 2_u64,
        RenderFormat::Webm => 3_u64,
    };

    let mut total = pricing.base_render_cost_micros;
    let mut total_duration_ms = 0_u64;
    let mut clip_count = 0_usize;
    let mut transition_count = 0_usize;
    let mut scene_costs_micros = BTreeMap::new();

    for seq in &project.sequences {
        let seq_duration_ms = seq.duration_ms();
        total_duration_ms = total_duration_ms
            .checked_add(seq_duration_ms)
            .ok_or_else(|| MediaError::BudgetExceeded("duration overflow".to_owned()))?;
        let seq_secs = seq_duration_ms.div_ceil(1_000).max(1);
        let duration_cost = seq_secs
            .checked_mul(per_sec)
            .and_then(|c| c.checked_mul(format_multiplier))
            .ok_or_else(|| MediaError::BudgetExceeded("cost calculation overflow".to_owned()))?;

        let mut seq_transitions = 0_u64;
        for track in &seq.tracks {
            clip_count = clip_count.saturating_add(track.clips.len());
            for clip in &track.clips {
                if let Some(t) = &clip.transition
                    && t.kind != crate::timeline::TransitionKind::Cut
                {
                    transition_count = transition_count.saturating_add(1);
                    seq_transitions = seq_transitions.saturating_add(1);
                }
            }
        }
        let transition_cost = seq_transitions
            .checked_mul(pricing.transition_cost_micros)
            .ok_or_else(|| MediaError::BudgetExceeded("transition cost overflow".to_owned()))?;
        let scene_cost = duration_cost
            .checked_add(transition_cost)
            .and_then(|c| c.checked_add(seq.estimated_render_cost_micros))
            .ok_or_else(|| MediaError::BudgetExceeded("scene cost overflow".to_owned()))?;
        total = total
            .checked_add(scene_cost)
            .ok_or_else(|| MediaError::BudgetExceeded("total cost overflow".to_owned()))?;
        scene_costs_micros.insert(seq.sequence_id.clone(), scene_cost);
    }

    Ok(CostEstimate {
        project_id: project.project_id.clone(),
        timeline_hash,
        format,
        engine,
        total_duration_ms,
        clip_count,
        transition_count,
        scene_costs_micros,
        estimated_cost_micros: total,
    })
}

/// Computes the canonical domain-separated bytes signed by an Ed25519 approval key (`MED-005`).
///
/// Binds `(tenant_id, project_id, timeline_hash, estimated_cost_micros)` alongside
/// `(approval_id, decided_by, decided_at_secs, decided_at_nanos)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn approval_signing_bytes(
    approval_id: &str,
    decided_by: &str,
    decided_at_secs: i64,
    decided_at_nanos: i32,
    tenant_id: &str,
    project_id: &str,
    timeline_hash: [u8; 32],
    estimated_cost_micros: u64,
) -> Vec<u8> {
    let hash_hex = hex_encode(&timeline_hash);
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(MEDIA_APPROVAL_DOMAIN);
    out.push(0);
    out.extend_from_slice(approval_id.as_bytes());
    out.push(0);
    out.extend_from_slice(decided_by.as_bytes());
    out.push(0);
    out.extend_from_slice(&decided_at_secs.to_le_bytes());
    out.extend_from_slice(&decided_at_nanos.to_le_bytes());
    out.push(0);
    out.extend_from_slice(tenant_id.as_bytes());
    out.push(0);
    out.extend_from_slice(project_id.as_bytes());
    out.push(0);
    out.extend_from_slice(hash_hex.as_bytes());
    out.push(0);
    out.extend_from_slice(&estimated_cost_micros.to_le_bytes());
    out
}

/// Signs a [`MediaApprovalProof`] using an [`Ed25519SigningKey`] bound to
/// `(tenant_id, project_id, timeline_hash, estimated_cost_micros)` (`MED-005`).
///
/// # Errors
///
/// Returns [`MediaError::Internal`] if signing fails.
#[allow(clippy::too_many_arguments)]
pub fn sign_media_approval(
    signing_key: &Ed25519SigningKey,
    approval_id: &str,
    decided_by: &str,
    decided_at_secs: i64,
    decided_at_nanos: i32,
    tenant_id: &str,
    project_id: &str,
    timeline_hash: [u8; 32],
    estimated_cost_micros: u64,
) -> Result<MediaApprovalProof, MediaError> {
    let msg = approval_signing_bytes(
        approval_id,
        decided_by,
        decided_at_secs,
        decided_at_nanos,
        tenant_id,
        project_id,
        timeline_hash,
        estimated_cost_micros,
    );
    let sig = signing_key
        .sign(&msg)
        .map_err(|err| MediaError::Internal(format!("Ed25519 signing failed: {err}")))?;
    Ok(MediaApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: decided_by.to_owned(),
        decided_at_secs,
        decided_at_nanos,
        signature: base64url_encode(&sig),
    })
}

/// Enforces `CostBudgetCap` and Ed25519 `ApprovalProof` binding fail-closed (`MED-005`, `INV-04`).
///
/// # Errors
///
/// - [`MediaError::BudgetExceeded`] if `cap` is invalid or `estimated_cost_micros > cap.max_cost_micros`.
/// - [`MediaError::ApprovalRequired`] if `estimated_cost_micros > cap.require_approval_above_micros`
///   and the proof is absent, stale, malformed, missing a configured verifying key, or fails Ed25519
///   verification against `(tenant_id, project_id, timeline_hash, estimated_cost_micros)`.
#[allow(clippy::too_many_arguments)]
pub fn enforce_cost_gate(
    cap: &CostBudgetCap,
    tenant_id: &str,
    project_id: &str,
    timeline_hash: [u8; 32],
    estimated_cost_micros: u64,
    approval: Option<&MediaApprovalProof>,
    verifying_key: Option<&Ed25519VerifyingKey>,
    max_approval_age_secs: i64,
    now_unix_secs: i64,
) -> Result<CostGateOutcome, MediaError> {
    match cap.check_cost(estimated_cost_micros)? {
        CostGateDecision::Allowed => Ok(CostGateOutcome::Allowed),
        CostGateDecision::RequiresApproval => {
            let Some(proof) = approval else {
                return Err(MediaError::ApprovalRequired(format!(
                    "estimated cost {estimated_cost_micros} exceeds approval threshold {}",
                    cap.require_approval_above_micros
                )));
            };
            if proof.approval_id.trim().is_empty()
                || proof.decided_by.trim().is_empty()
                || proof.signature.trim().is_empty()
            {
                return Err(MediaError::ApprovalRequired(
                    "ApprovalProof must include non-empty approval_id, decided_by, and signature"
                        .to_owned(),
                ));
            }
            if !(0..1_000_000_000).contains(&proof.decided_at_nanos) {
                return Err(MediaError::ApprovalRequired(
                    "ApprovalProof decided_at_nanos out of range".to_owned(),
                ));
            }
            let age = now_unix_secs.saturating_sub(proof.decided_at_secs).abs();
            if age > max_approval_age_secs {
                return Err(MediaError::ApprovalRequired(
                    "ApprovalProof timestamp is stale or outside allowed clock skew".to_owned(),
                ));
            }
            let Some(vk) = verifying_key else {
                return Err(MediaError::ApprovalRequired(
                    "approval_verifying_key is not configured (fail-closed)".to_owned(),
                ));
            };
            let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
                MediaError::ApprovalRequired(
                    "malformed base64url ApprovalProof signature".to_owned(),
                )
            })?;
            let msg = approval_signing_bytes(
                &proof.approval_id,
                &proof.decided_by,
                proof.decided_at_secs,
                proof.decided_at_nanos,
                tenant_id,
                project_id,
                timeline_hash,
                estimated_cost_micros,
            );
            vk.verify(&msg, &raw_sig).map_err(|_| {
                MediaError::ApprovalRequired(
                    "invalid ApprovalProof Ed25519 signature or parameter binding".to_owned(),
                )
            })?;
            Ok(CostGateOutcome::ApprovedWithProof {
                approval_id: proof.approval_id.clone(),
                decided_by: proof.decided_by.clone(),
            })
        }
    }
}
