//! Shared media artifact envelopes, resumable progress checkpoints, and cost-budget guards
//! (`spec/23-media-artifacts.md`, `MED-001`..`MED-005`, `ADR-064`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::snapshot::TrustTier;

/// Schemes explicitly forbidden in [`ArtifactRef::uri`] (`MED-002`, `INV-15`).
pub const FORBIDDEN_ARTIFACT_SCHEMES: &[&str] = &["data:", "javascript:", "about:", "blob:"];

/// Typed validation and budget errors for media artifacts and checkpoints (`MED-001`..`MED-005`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArtifactError {
    /// Required identifier or MIME type is missing or malformed.
    #[error("invalid artifact field `{field}`: {reason}")]
    InvalidField {
        /// Offending field name.
        field: &'static str,
        /// Sanitized validation error detail.
        reason: &'static str,
    },
    /// Artifact URI uses a forbidden scheme, contains inline userinfo, or escapes local syntax.
    #[error("unsafe artifact URI: {reason}")]
    UnsafeUri {
        /// Sanitized failure reason (never echoes raw URI userinfo).
        reason: &'static str,
    },
    /// Cost budget cap configuration is inconsistent or exceeded.
    #[error("media cost budget error: {reason}")]
    CostBudgetExceeded {
        /// Failure detail.
        reason: String,
    },
}

/// Decision returned by [`CostBudgetCap::check_cost`] (`MED-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CostGateDecision {
    /// Estimated or spent cost is within budget and below the approval threshold.
    Allowed,
    /// Cost is within `max_cost_micros` but exceeds `require_approval_above_micros` (`NGC-032`).
    RequiresApproval,
}

/// Reference envelope for binary media payloads exchanged across GAP layers (`MED-001`..`MED-003`).
///
/// Inline base64 `data:` URIs are strictly forbidden (`MED-002`) so request and GraphQL memory
/// stays bounded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    /// Stable artifact identifier scoped under the caller's tenant (`INV-09`).
    pub artifact_id: String,
    /// Safe retrieval URI (`artifact://...`, `file:///...`, or `https://...`; no `data:` or userinfo).
    pub uri: String,
    /// Media MIME type (`type/subtype`, e.g. `video/mp4`).
    pub mime_type: String,
    /// Exact payload length in bytes.
    pub byte_size: u64,
    /// 64-hex-character `blake3` digest of the referenced payload.
    pub blake3_digest: String,
    /// Optional media duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Optional frame width in pixels (`>= 1` when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Optional frame height in pixels (`>= 1` when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Optional frame rate in frames per second (finite and `> 0.0` when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<f64>,
    /// Time-to-live in seconds (`>= 1`, `MED-003`).
    pub ttl_secs: u64,
    /// Trust tier assigned to the artifact origin (`ADR-013`).
    pub trust_tier: TrustTier,
}

/// Returns `true` when `text` is a valid 64-character ASCII hexadecimal digest.
#[must_use]
pub fn is_blake3_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates that `uri` uses an allowed artifact scheme (`artifact://`, `file:///`, `https://`),
/// contains no forbidden scheme (`data:`, `javascript:`, `about:`, `blob:`), has no embedded
/// userinfo, and contains no control/whitespace/traversal hazards (`MED-002`, `INV-15`).
///
/// # Errors
///
/// Returns [`ArtifactError::UnsafeUri`] if `uri` violates any safety rule.
pub fn validate_artifact_uri(uri: &str) -> Result<(), ArtifactError> {
    if uri.is_empty() || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ArtifactError::UnsafeUri {
            reason: "URI must be non-empty without whitespace or control characters",
        });
    }
    let lower = uri.to_ascii_lowercase();
    if FORBIDDEN_ARTIFACT_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(scheme))
    {
        return Err(ArtifactError::UnsafeUri {
            reason: "inline data:/javascript:/about:/blob: URIs are forbidden (MED-002)",
        });
    }
    if let Some(rest) = lower.strip_prefix("file:///") {
        let raw_tail = &uri["file:///".len()..];
        if rest.is_empty()
            || raw_tail.contains('\\')
            || raw_tail.contains('?')
            || raw_tail.contains('#')
            || rest.contains("%2e")
            || rest.contains("%00")
            || rest.contains("%5c")
            || raw_tail.split('/').any(|seg| seg == "..")
        {
            return Err(ArtifactError::UnsafeUri {
                reason: "file:/// URI must be a non-empty normalized absolute path without `..`, query, fragment, or encoded traversal",
            });
        }
        return Ok(());
    }
    if let Some(rest) = uri
        .get(..11)
        .filter(|p| p.eq_ignore_ascii_case("artifact://"))
        .map(|_| &uri[11..])
    {
        if rest.is_empty()
            || rest.starts_with('/')
            || rest.contains('@')
            || rest.contains('\\')
            || rest.split('/').any(|seg| seg == "..")
        {
            return Err(ArtifactError::UnsafeUri {
                reason: "artifact:// URI must contain a non-empty path without userinfo or `..`",
            });
        }
        return Ok(());
    }
    if let Some(rest) = uri
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &uri[8..])
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(ArtifactError::UnsafeUri {
                reason: "embedded userinfo in https:// artifact URI is forbidden (INV-15)",
            });
        }
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err(ArtifactError::UnsafeUri {
                reason: "https:// artifact URI must include a non-empty host",
            });
        }
        return Ok(());
    }
    Err(ArtifactError::UnsafeUri {
        reason: "URI scheme must be artifact://, file:///, or https://",
    })
}

fn is_valid_mime_type(mime: &str) -> bool {
    let Some((kind, subtype)) = mime.split_once('/') else {
        return false;
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_'))
    };
    valid_part(kind) && valid_part(subtype)
}

impl ArtifactRef {
    /// Validates all fields and URI safety rules of this [`ArtifactRef`] (`MED-001`..`MED-003`).
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError`] on invalid ID, unsafe URI, malformed MIME/digest, zero TTL, zero
    /// dimensions, or non-finite/non-positive `fps`.
    pub fn validate(&self) -> Result<(), ArtifactError> {
        if self.artifact_id.is_empty()
            || self.artifact_id.len() > 128
            || !self
                .artifact_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ArtifactError::InvalidField {
                field: "artifact_id",
                reason: "must be 1..=128 ASCII [A-Za-z0-9._-] characters",
            });
        }
        validate_artifact_uri(&self.uri)?;
        if !is_valid_mime_type(&self.mime_type) {
            return Err(ArtifactError::InvalidField {
                field: "mime_type",
                reason: "must be a valid type/subtype MIME identifier",
            });
        }
        if !is_blake3_hex64(&self.blake3_digest) {
            return Err(ArtifactError::InvalidField {
                field: "blake3_digest",
                reason: "must be a 64-hex-character BLAKE3 digest",
            });
        }
        if self.width == Some(0) {
            return Err(ArtifactError::InvalidField {
                field: "width",
                reason: "must be >= 1 when present",
            });
        }
        if self.height == Some(0) {
            return Err(ArtifactError::InvalidField {
                field: "height",
                reason: "must be >= 1 when present",
            });
        }
        if let Some(fps) = self.fps
            && (!fps.is_finite() || fps <= 0.0)
        {
            return Err(ArtifactError::InvalidField {
                field: "fps",
                reason: "must be a finite value > 0.0 when present",
            });
        }
        if self.ttl_secs == 0 {
            return Err(ArtifactError::InvalidField {
                field: "ttl_secs",
                reason: "must be >= 1 second (MED-003)",
            });
        }
        Ok(())
    }
}

/// Lifecycle stage of a resumable async media job (`MED-004`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MediaStage {
    /// Waiting to start.
    Queued,
    /// Inspecting input media metadata (`ffprobe` or pure header probe).
    Probing,
    /// Transcoding audio/video streams.
    Transcoding,
    /// Rendering timeline compositions or frames.
    Rendering,
    /// Muxing streams and subtitles into container output.
    Muxing,
    /// Verifying output integrity and `BLAKE3` digest.
    Verifying,
    /// Finished successfully.
    Completed,
    /// Terminated with an error.
    Failed,
    /// Cancelled cooperatively (`INV-12`).
    Cancelled,
}

/// Resumable checkpoint emitted by long-running media tasks (`MED-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaProgressCheckpoint {
    /// Unique job identifier scoped under `TenantId` (`INV-09`).
    pub job_id: String,
    /// Current pipeline stage.
    pub stage: MediaStage,
    /// Completed work units in this stage or job.
    pub completed_units: u64,
    /// Optional known total work units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_units: Option<u64>,
    /// Optional last committed intermediate [`ArtifactRef::artifact_id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_artifact_id: Option<String>,
    /// Opaque idempotent resume token.
    pub resume_token: String,
    /// Cumulative cost spent in micro-units (`10^-6` currency unit).
    pub cost_spent_micros: u64,
}

impl MediaProgressCheckpoint {
    /// Validates checkpoint identifiers and monotonic unit bounds (`MED-004`).
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::InvalidField`] if identifiers are empty or `completed_units > total_units`.
    pub fn validate(&self) -> Result<(), ArtifactError> {
        if self.job_id.trim().is_empty() || self.job_id.chars().any(char::is_control) {
            return Err(ArtifactError::InvalidField {
                field: "job_id",
                reason: "must be non-empty without control characters",
            });
        }
        if self.resume_token.trim().is_empty() || self.resume_token.chars().any(char::is_control) {
            return Err(ArtifactError::InvalidField {
                field: "resume_token",
                reason: "must be non-empty without control characters",
            });
        }
        if let Some(total) = self.total_units
            && self.completed_units > total
        {
            return Err(ArtifactError::InvalidField {
                field: "completed_units",
                reason: "must not exceed total_units",
            });
        }
        Ok(())
    }
}

/// Deterministic cost budget ceiling and human-approval threshold for media jobs (`MED-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CostBudgetCap {
    /// Hard maximum cost allowed in micro-units (`>= require_approval_above_micros`).
    pub max_cost_micros: u64,
    /// Cost threshold above which Cedar `Mutate` + `ApprovalProof` is required (`NGC-032`).
    pub require_approval_above_micros: u64,
}

impl CostBudgetCap {
    /// Validates that `require_approval_above_micros <= max_cost_micros` (`MED-005`).
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::InvalidField`] if the approval threshold exceeds the hard cap.
    pub fn validate(&self) -> Result<(), ArtifactError> {
        if self.require_approval_above_micros > self.max_cost_micros {
            return Err(ArtifactError::InvalidField {
                field: "require_approval_above_micros",
                reason: "must be <= max_cost_micros (MED-005)",
            });
        }
        Ok(())
    }

    /// Evaluates `cost_micros` against this cap (`MED-005`).
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::CostBudgetExceeded`] if the cap config is invalid or `cost_micros`
    /// exceeds `max_cost_micros`.
    pub fn check_cost(&self, cost_micros: u64) -> Result<CostGateDecision, ArtifactError> {
        self.validate()?;
        if cost_micros > self.max_cost_micros {
            return Err(ArtifactError::CostBudgetExceeded {
                reason: format!(
                    "cost {cost_micros} exceeds max_cost_micros {}",
                    self.max_cost_micros
                ),
            });
        }
        if cost_micros > self.require_approval_above_micros {
            Ok(CostGateDecision::RequiresApproval)
        } else {
            Ok(CostGateDecision::Allowed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_ref(uri: &str) -> ArtifactRef {
        ArtifactRef {
            artifact_id: "clip-001".to_owned(),
            uri: uri.to_owned(),
            mime_type: "video/mp4".to_owned(),
            byte_size: 4096,
            blake3_digest: DIGEST.to_owned(),
            duration_ms: Some(1500),
            width: Some(1920),
            height: Some(1080),
            fps: Some(30.0),
            ttl_secs: 3600,
            trust_tier: TrustTier::T1,
        }
    }

    // spec: MED-001, MED-002
    #[test]
    fn artifact_ref_accepts_safe_uris_and_rejects_inline_data() {
        for ok in [
            "artifact://tenant-a/clip-001.mp4",
            "file:///var/gap/media/clip-001.mp4",
            "https://media.example.com/clip-001.mp4",
        ] {
            sample_ref(ok).validate().expect("safe URI must validate");
        }
        for bad in [
            "data:video/mp4;base64,AAAA",
            "DATA:text/plain,abc",
            "javascript:alert(1)",
            "about:blank",
            "blob:https://example.com/1",
            "artifact://user:pass@tenant-a/clip-001.mp4",
            "artifact://user@tenant-a/clip-001.mp4",
            "file:///var/../etc/passwd",
            "file:///var/gap/media/..#frag",
            "file:///var/gap/media/clip.mp4?dl=1",
            "file:///var/gap/media/clip.mp4#x",
            "file:///var/gap/%2e%2e/etc/passwd",
            "file:///var/gap/%2E%2E/etc/passwd",
            "file:///var/gap/clip%00.mp4",
            "file:///var/gap/dir%5cfile.mp4",
            "file:///var/gap/dir%5Cfile.mp4",
            "https://user:pass@example.com/a.mp4",
            "http://example.com/insecure.mp4",
        ] {
            assert!(
                sample_ref(bad).validate().is_err(),
                "expected URI `{bad}` to be rejected"
            );
        }
    }

    // spec: MED-001, MED-004, MED-005
    #[test]
    fn checkpoint_and_cost_budget_cap_validate_bounds() {
        let mut r = sample_ref("artifact://a/b");
        r.fps = Some(f64::NAN);
        assert!(r.validate().is_err());

        let cp = MediaProgressCheckpoint {
            job_id: "job-1".to_owned(),
            stage: MediaStage::Transcoding,
            completed_units: 5,
            total_units: Some(10),
            last_artifact_id: Some("clip-001".to_owned()),
            resume_token: "tok-5".to_owned(),
            cost_spent_micros: 250,
        };
        cp.validate().expect("valid checkpoint");

        let cap = CostBudgetCap {
            max_cost_micros: 1_000,
            require_approval_above_micros: 500,
        };
        assert_eq!(cap.check_cost(500).unwrap(), CostGateDecision::Allowed);
        assert_eq!(
            cap.check_cost(501).unwrap(),
            CostGateDecision::RequiresApproval
        );
        assert!(cap.check_cost(1_001).is_err());
    }
}
