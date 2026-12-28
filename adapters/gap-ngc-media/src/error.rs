//! Typed error hierarchy and GAP/NGC wire-code mapping for `gap-ngc-media` (`MED-001`..`MED-008`).

use gap_core::artifact::ArtifactError;
use gap_core::error::{ErrorCode, NgcErrorCode, NgcErrorInfo, clamp_error_message};
use serde_json::{Map, Value};
use thiserror::Error;

/// Typed errors emitted by `gap-ngc-media` operations (`MED-001`..`MED-008`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MediaError {
    /// Input validation or schema failure (`GAP_VALIDATION_ERROR`).
    #[error("media validation error: {0}")]
    Validation(String),
    /// Unsafe URI, symlink escape, or path traversal blocked (`GAP_FORBIDDEN`, `MED-002`).
    #[error("media access forbidden: {0}")]
    Forbidden(String),
    /// Artifact, project, or checkpoint not found inside tenant scope (`GAP_NOT_FOUND`, `INV-09`).
    #[error("media resource not found: {0}")]
    NotFound(String),
    /// Digest, byte-size, MIME magic-byte, or extension spoofing check failed (`GAP_VALIDATION_ERROR`).
    #[error("artifact integrity verification failed: {0}")]
    IntegrityMismatch(String),
    /// Cost exceeded `max_cost_micros` or overflowed (`GAP_BUDGET_EXCEEDED`, `MED-005`).
    #[error("media cost budget exceeded: {0}")]
    BudgetExceeded(String),
    /// Cost exceeded `require_approval_above_micros` without valid Ed25519 proof (`GAP_APPROVAL_REQUIRED`, `MED-005`).
    #[error("media approval required: {0}")]
    ApprovalRequired(String),
    /// Optional binary (`ffmpeg`, `ffprobe`, `remotion`) absent or feature unavailable (`GAP_UNSUPPORTED_FEATURE`, `MED-007`).
    #[error("unsupported media feature: {0}")]
    UnsupportedFeature(String),
    /// Subprocess or request deadline expired (`GAP_DEADLINE_EXCEEDED`, `INV-12`).
    #[error("media operation deadline exceeded: {0}")]
    DeadlineExceeded(String),
    /// Operation cancelled cooperatively (`GAP_CANCELLED`, `INV-12`).
    #[error("media operation cancelled")]
    Cancelled,
    /// Subprocess failed or produced bounded/invalid output (`GAP_UPSTREAM_ERROR`).
    #[error("media engine execution error: {0}")]
    EngineFailed(String),
    /// Internal I/O or invariant error (`GAP_INTERNAL`).
    #[error("media internal error: {0}")]
    Internal(String),
}

impl From<ArtifactError> for MediaError {
    fn from(err: ArtifactError) -> Self {
        match err {
            ArtifactError::UnsafeUri { reason } => Self::Forbidden(reason.to_owned()),
            ArtifactError::CostBudgetExceeded { reason } => Self::BudgetExceeded(reason),
            ArtifactError::InvalidField { field, reason } => {
                Self::Validation(format!("invalid `{field}`: {reason}"))
            }
        }
    }
}

impl MediaError {
    /// Returns the canonical GAP GraphQL [`ErrorCode`] for this error (`ADR-023`).
    #[must_use]
    pub const fn gap_error_code(&self) -> ErrorCode {
        match self {
            Self::Validation(_) | Self::IntegrityMismatch(_) => ErrorCode::ValidationError,
            Self::Forbidden(_) => ErrorCode::Forbidden,
            Self::NotFound(_) => ErrorCode::UnknownField,
            Self::BudgetExceeded(_) => ErrorCode::BudgetExceeded,
            Self::ApprovalRequired(_) => ErrorCode::ApprovalRequired,
            Self::UnsupportedFeature(_) => ErrorCode::UnsupportedFeature,
            Self::DeadlineExceeded(_) => ErrorCode::DeadlineExceeded,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::EngineFailed(_) | Self::Internal(_) => ErrorCode::Internal,
        }
    }

    /// Returns the canonical string tag for `details["gap_code"]` (`ADR-023`).
    #[must_use]
    pub const fn gap_code_str(&self) -> &'static str {
        match self {
            Self::Validation(_) | Self::IntegrityMismatch(_) => "GAP_VALIDATION_ERROR",
            Self::Forbidden(_) => "GAP_FORBIDDEN",
            Self::NotFound(_) => "GAP_NOT_FOUND",
            Self::BudgetExceeded(_) => "GAP_BUDGET_EXCEEDED",
            Self::ApprovalRequired(_) => "GAP_APPROVAL_REQUIRED",
            Self::UnsupportedFeature(_) => "GAP_UNSUPPORTED_FEATURE",
            Self::DeadlineExceeded(_) => "GAP_DEADLINE_EXCEEDED",
            Self::Cancelled => "GAP_CANCELLED",
            Self::EngineFailed(_) => "GAP_UPSTREAM_ERROR",
            Self::Internal(_) => "GAP_INTERNAL",
        }
    }

    /// Returns the corresponding [`NgcErrorCode`].
    #[must_use]
    pub const fn ngc_error_code(&self) -> NgcErrorCode {
        match self {
            Self::Validation(_) | Self::IntegrityMismatch(_) => NgcErrorCode::InvalidArgument,
            Self::Forbidden(_) | Self::ApprovalRequired(_) => NgcErrorCode::PermissionDenied,
            Self::NotFound(_) => NgcErrorCode::NotFound,
            Self::BudgetExceeded(_) => NgcErrorCode::ResourceExhausted,
            Self::UnsupportedFeature(_) => NgcErrorCode::Unimplemented,
            Self::DeadlineExceeded(_) => NgcErrorCode::DeadlineExceeded,
            Self::Cancelled => NgcErrorCode::Cancelled,
            Self::EngineFailed(_) => NgcErrorCode::UpstreamError,
            Self::Internal(_) => NgcErrorCode::Internal,
        }
    }

    /// Converts this error into a bounded, sanitized [`NgcErrorInfo`] with `details["gap_code"]`.
    #[must_use]
    pub fn into_ngc_error(self) -> NgcErrorInfo {
        let mut details = Map::new();
        details.insert(
            "gap_code".to_owned(),
            Value::String(self.gap_code_str().to_owned()),
        );
        NgcErrorInfo::new(self.ngc_error_code(), clamp_error_message(self.to_string()))
            .with_details(details)
    }
}
