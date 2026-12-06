//! Vector validation, Matryoshka dimension truncation, L2 normalization, and canonical model
//! pinning (`RTE-002`, `RTE-008`, `WP-M13-02`).

use gap_core::error::{ErrorCode, GapError, GapResult};

/// Builds the canonical `(model_id, effective_dim)` pin string stored in
/// `ElementIndex.embedding_model_id` (`RTE-002`, `RTE-008`).
///
/// Format: `"<trimmed_model_id>@<effective_dim>"` (for example `"bge-m3@512"`).
#[must_use]
pub fn canonical_model_pin(model_id: &str, effective_dim: usize) -> String {
    format!("{}@{effective_dim}", model_id.trim())
}

/// Validates finiteness and L2-normalizes `vector` in place using `f64` norm accumulation (`RTE-008`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `vector` is empty, contains `NaN`/`Inf`, or has zero
/// L2 norm (which cannot be normalized without producing `NaN`).
pub fn l2_normalize(vector: &mut [f32]) -> GapResult<()> {
    if vector.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "cannot L2-normalize an empty embedding vector",
        ));
    }
    let mut norm_sq = 0.0_f64;
    for &v in vector.iter() {
        if !v.is_finite() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "embedding vector contains non-finite value (NaN or Inf)",
            ));
        }
        let vf = f64::from(v);
        norm_sq += vf * vf;
    }
    if !norm_sq.is_finite() || norm_sq <= 0.0 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "cannot L2-normalize a zero-norm or overflowing embedding vector",
        ));
    }
    let inv_norm = 1.0_f64 / norm_sq.sqrt();
    for v in vector.iter_mut() {
        let scaled = (f64::from(*v) * inv_norm) as f32;
        if !scaled.is_finite() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "L2 normalization produced a non-finite component",
            ));
        }
        *v = scaled;
    }
    Ok(())
}

/// Validates an embedding vector, applies optional Matryoshka prefix truncation (`truncate_dim`),
/// and optionally L2-normalizes the resulting vector (`RTE-008`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] when:
/// - `raw` is empty or contains any non-finite (`NaN`/`Inf`) coordinate,
/// - `expected_raw_dim` is `Some(expected)` and `raw.len() != expected`,
/// - `truncate_dim` is `Some(0)` or exceeds `raw.len()`,
/// - `normalize_l2` is `true` and the (possibly truncated) vector has zero L2 norm.
pub fn postprocess_vector(
    mut raw: Vec<f32>,
    expected_raw_dim: Option<usize>,
    truncate_dim: Option<usize>,
    normalize_l2: bool,
) -> GapResult<Vec<f32>> {
    if raw.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding provider returned an empty vector",
        ));
    }
    if raw.iter().any(|v| !v.is_finite()) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding vector contains non-finite value (NaN or Inf)",
        ));
    }
    if let Some(expected) = expected_raw_dim {
        if expected == 0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "expected embedding dimension must be greater than 0",
            ));
        }
        if raw.len() != expected {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "embedding dimension mismatch: expected {expected}, got {}",
                    raw.len()
                ),
            ));
        }
    }
    if let Some(target_dim) = truncate_dim {
        if target_dim == 0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "truncate_dimensions must be greater than 0",
            ));
        }
        if target_dim > raw.len() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "truncate_dimensions ({target_dim}) exceeds raw embedding dimension ({})",
                    raw.len()
                ),
            ));
        }
        raw.truncate(target_dim);
    }
    if normalize_l2 {
        l2_normalize(&mut raw)?;
    }
    Ok(raw)
}

/// Postprocesses a vector returned by an HTTP provider that may or may not have honored a native
/// `dimensions` / `outputDimensionality` / `output_dimension` request parameter (`RTE-008`).
///
/// When `native_dim_requested` is `true` and `truncate_dim` is `Some(target_dim)`, accepts either:
/// - `raw.len() == target_dim` (provider natively reduced dimensionality), or
/// - `raw.len() == raw_dim` (provider returned full native dimension, sliced client-side).
///
/// Any other length fails closed with [`ErrorCode::ValidationError`].
pub fn postprocess_provider_vector(
    raw: Vec<f32>,
    raw_dim: usize,
    truncate_dim: Option<usize>,
    native_dim_requested: bool,
    normalize_l2: bool,
) -> GapResult<Vec<f32>> {
    if native_dim_requested && let Some(target_dim) = truncate_dim {
        if raw.len() == target_dim {
            return postprocess_vector(raw, Some(target_dim), None, normalize_l2);
        }
        if raw.len() == raw_dim {
            return postprocess_vector(raw, Some(raw_dim), Some(target_dim), normalize_l2);
        }
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "embedding dimension mismatch: expected native {target_dim} or raw {raw_dim}, got {}",
                raw.len()
            ),
        ));
    }
    postprocess_vector(raw, Some(raw_dim), truncate_dim, normalize_l2)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    // spec: RTE-008
    #[test]
    fn rte_008_canonical_model_pin_formats_trimmed_id_and_dim() {
        assert_eq!(canonical_model_pin("bge-m3", 512), "bge-m3@512");
        assert_eq!(
            canonical_model_pin("  gemini-embedding-001  ", 768),
            "gemini-embedding-001@768"
        );
    }

    // spec: RTE-008
    #[test]
    fn rte_008_postprocess_matryoshka_truncates_and_renormalizes() {
        let raw = vec![3.0_f32, 4.0, 12.0, 5.0];
        let out = postprocess_vector(raw, Some(4), Some(2), true).expect("postprocess");
        assert_eq!(out.len(), 2);
        assert!((out[0] - 0.6).abs() < 1e-6);
        assert!((out[1] - 0.8).abs() < 1e-6);
        let norm_sq: f32 = out.iter().map(|v| v * v).sum();
        assert!((norm_sq - 1.0).abs() < 1e-6);
    }

    // spec: RTE-008
    #[test]
    fn rte_008_postprocess_rejects_nan_inf_zero_and_bad_dims() {
        assert_eq!(
            postprocess_vector(vec![], None, None, true)
                .expect_err("empty")
                .code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            postprocess_vector(vec![1.0, f32::NAN], Some(2), None, true)
                .expect_err("nan")
                .code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            postprocess_vector(vec![1.0, f32::INFINITY], Some(2), None, true)
                .expect_err("inf")
                .code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            postprocess_vector(vec![0.0, 0.0], Some(2), None, true)
                .expect_err("zero norm")
                .code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            postprocess_vector(vec![1.0, 2.0], Some(3), None, true)
                .expect_err("raw mismatch")
                .code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            postprocess_vector(vec![1.0, 2.0], Some(2), Some(4), true)
                .expect_err("truncate exceeds raw")
                .code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            postprocess_vector(vec![1.0, 2.0], Some(2), Some(0), true)
                .expect_err("truncate zero")
                .code(),
            ErrorCode::ValidationError
        );
    }

    // spec: RTE-008
    #[test]
    fn rte_008_postprocess_provider_vector_accepts_native_or_client_slice() {
        let native = postprocess_provider_vector(vec![3.0, 4.0], 4, Some(2), true, true)
            .expect("native dim honored");
        assert_eq!(native.len(), 2);
        assert!((native[0] - 0.6).abs() < 1e-6);

        let full = postprocess_provider_vector(vec![3.0, 4.0, 9.0, 10.0], 4, Some(2), true, true)
            .expect("client-side matryoshka fallback");
        assert_eq!(full.len(), 2);
        assert!((full[0] - 0.6).abs() < 1e-6);

        assert!(postprocess_provider_vector(vec![1.0, 2.0, 3.0], 4, Some(2), true, true).is_err());
    }
}
