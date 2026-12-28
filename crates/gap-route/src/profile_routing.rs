//! Locality-aware (`LocalOnly` hard filter) and context-budget-aware (`recommended_chunk_tokens`)
//! routing helpers (`PROF-003`, `PROF-004`, `ARC-002`).
//!
//! Pure deterministic helpers with zero ML dependencies.

/// Declared data/compute locality of a candidate peer or branch (`PROF-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoutingLocality {
    /// Processing stays strictly on local machine or isolated LAN.
    LocalOnly,
    /// Local-first with possible cloud fallback.
    Hybrid,
    /// Cloud-hosted execution.
    CloudOnly,
}

/// Caller or policy locality constraint applied before candidate ranking (`PROF-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalityRequirement {
    /// Hard filter: ONLY [`RoutingLocality::LocalOnly`] candidates are permitted.
    LocalOnly,
    /// Permits [`RoutingLocality::LocalOnly`] and [`RoutingLocality::Hybrid`], rejecting cloud-only.
    AllowHybrid,
    /// Permits all locality classes.
    Any,
}

/// Metadata slice representing one candidate route evaluated for locality and context budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalityCandidate {
    /// Stable branch or peer identifier.
    pub id: String,
    /// Declared execution locality.
    pub locality: RoutingLocality,
    /// Optional declared maximum input context window in tokens.
    pub max_context_tokens: Option<u32>,
    /// Optional peer-recommended chunk size in tokens.
    pub recommended_chunk_tokens: Option<u32>,
}

/// Deterministic chunk sizing recommendation computed from context budget constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkBudgetAdvice {
    /// Safe maximum chunk size in tokens (`>= 1`).
    pub chunk_tokens: u32,
    /// Effective input context ceiling used for calculation.
    pub max_context_tokens: u32,
    /// Output tokens reserved for the peer response.
    pub reserved_output_tokens: u32,
    /// Protocol framing/system overhead tokens deducted from the window.
    pub overhead_tokens: u32,
    /// `true` when `payload_tokens <= chunk_tokens`.
    pub fits_single_chunk: bool,
}

/// Returns `true` when `candidate` satisfies `requirement` (`LocalOnly` is a hard filter).
#[must_use]
pub const fn is_locality_allowed(
    requirement: LocalityRequirement,
    candidate: RoutingLocality,
) -> bool {
    match requirement {
        LocalityRequirement::LocalOnly => matches!(candidate, RoutingLocality::LocalOnly),
        LocalityRequirement::AllowHybrid => {
            matches!(
                candidate,
                RoutingLocality::LocalOnly | RoutingLocality::Hybrid
            )
        }
        LocalityRequirement::Any => true,
    }
}

/// Hard-filters `candidates` by `requirement`, returning references strictly matching the policy.
#[must_use]
pub fn filter_by_locality<T, F>(
    candidates: &[T],
    requirement: LocalityRequirement,
    locality_of: F,
) -> Vec<&T>
where
    F: Fn(&T) -> RoutingLocality,
{
    candidates
        .iter()
        .filter(|cand| is_locality_allowed(requirement, locality_of(cand)))
        .collect()
}

/// Hard-filters [`LocalityCandidate`] entries by `requirement`.
#[must_use]
pub fn filter_locality_candidates(
    candidates: &[LocalityCandidate],
    requirement: LocalityRequirement,
) -> Vec<LocalityCandidate> {
    candidates
        .iter()
        .filter(|cand| is_locality_allowed(requirement, cand.locality))
        .cloned()
        .collect()
}

/// Computes a safe chunk token budget given context ceiling, peer hint, payload size, and reserves.
///
/// Returns `None` when no budget signal exists or the usable window collapses to `0`.
/// Never trusts a peer `recommended_chunk_tokens` that exceeds the usable window.
#[must_use]
pub fn recommend_chunk_tokens(
    max_context_tokens: Option<u32>,
    peer_recommended_chunk_tokens: Option<u32>,
    payload_tokens: u32,
    reserved_output_tokens: u32,
    overhead_tokens: u32,
) -> Option<ChunkBudgetAdvice> {
    match max_context_tokens {
        Some(max_ctx) => {
            if max_ctx == 0 {
                return None;
            }
            let usable = max_ctx
                .saturating_sub(reserved_output_tokens)
                .saturating_sub(overhead_tokens);
            if usable == 0 {
                return None;
            }
            let chunk_tokens = match peer_recommended_chunk_tokens {
                Some(rec) if rec > 0 => rec.min(usable),
                _ => usable,
            };
            Some(ChunkBudgetAdvice {
                chunk_tokens,
                max_context_tokens: max_ctx,
                reserved_output_tokens,
                overhead_tokens,
                fits_single_chunk: payload_tokens <= chunk_tokens,
            })
        }
        None => {
            let rec = peer_recommended_chunk_tokens.filter(|&v| v > 0)?;
            Some(ChunkBudgetAdvice {
                chunk_tokens: rec,
                max_context_tokens: rec
                    .saturating_add(reserved_output_tokens)
                    .saturating_add(overhead_tokens),
                reserved_output_tokens,
                overhead_tokens,
                fits_single_chunk: payload_tokens <= rec,
            })
        }
    }
}

/// Applies [`LocalityRequirement`] hard filtering and attaches [`ChunkBudgetAdvice`] per survivor.
#[must_use]
pub fn select_by_locality_and_budget(
    candidates: &[LocalityCandidate],
    requirement: LocalityRequirement,
    payload_tokens: u32,
    reserved_output_tokens: u32,
    overhead_tokens: u32,
) -> Vec<(&LocalityCandidate, Option<ChunkBudgetAdvice>)> {
    filter_by_locality(candidates, requirement, |c| c.locality)
        .into_iter()
        .map(|cand| {
            let advice = recommend_chunk_tokens(
                cand.max_context_tokens,
                cand.recommended_chunk_tokens,
                payload_tokens,
                reserved_output_tokens,
                overhead_tokens,
            );
            (cand, advice)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: PROF-003, PROF-004
    #[test]
    fn prof_004_local_only_hard_filter_rejects_hybrid_and_cloud() {
        let candidates = vec![
            LocalityCandidate {
                id: "local-1".to_owned(),
                locality: RoutingLocality::LocalOnly,
                max_context_tokens: Some(8_192),
                recommended_chunk_tokens: Some(2_048),
            },
            LocalityCandidate {
                id: "hybrid-1".to_owned(),
                locality: RoutingLocality::Hybrid,
                max_context_tokens: Some(32_768),
                recommended_chunk_tokens: Some(8_192),
            },
            LocalityCandidate {
                id: "cloud-1".to_owned(),
                locality: RoutingLocality::CloudOnly,
                max_context_tokens: Some(128_000),
                recommended_chunk_tokens: Some(16_384),
            },
        ];

        let local_only = filter_locality_candidates(&candidates, LocalityRequirement::LocalOnly);
        assert_eq!(local_only.len(), 1);
        assert_eq!(local_only[0].id, "local-1");

        let allow_hybrid =
            filter_locality_candidates(&candidates, LocalityRequirement::AllowHybrid);
        assert_eq!(allow_hybrid.len(), 2);
        assert!(
            allow_hybrid
                .iter()
                .all(|c| c.locality != RoutingLocality::CloudOnly)
        );

        let any = filter_locality_candidates(&candidates, LocalityRequirement::Any);
        assert_eq!(any.len(), 3);
    }

    // spec: PROF-004
    #[test]
    fn prof_004_recommended_chunk_tokens_clamps_to_usable_window() {
        // Peer claims 10_000 chunk tokens on an 8_192 window with 1_000 output + 192 overhead -> 7_000.
        let clamped =
            recommend_chunk_tokens(Some(8_192), Some(10_000), 7_500, 1_000, 192).expect("advice");
        assert_eq!(clamped.chunk_tokens, 7_000);
        assert!(!clamped.fits_single_chunk);

        // Smaller peer hint respected.
        let smaller =
            recommend_chunk_tokens(Some(8_192), Some(2_048), 2_000, 1_000, 192).expect("advice");
        assert_eq!(smaller.chunk_tokens, 2_048);
        assert!(smaller.fits_single_chunk);

        // Exhausted window returns None.
        assert_eq!(
            recommend_chunk_tokens(Some(1_000), Some(500), 100, 800, 200),
            None
        );
        assert_eq!(recommend_chunk_tokens(Some(0), Some(500), 100, 0, 0), None);
        assert_eq!(recommend_chunk_tokens(None, None, 100, 0, 0), None);

        // Combined helper drops non-local peers and attaches chunk advice.
        let cands = vec![
            LocalityCandidate {
                id: "cloud".to_owned(),
                locality: RoutingLocality::CloudOnly,
                max_context_tokens: Some(64_000),
                recommended_chunk_tokens: Some(8_000),
            },
            LocalityCandidate {
                id: "local".to_owned(),
                locality: RoutingLocality::LocalOnly,
                max_context_tokens: Some(4_096),
                recommended_chunk_tokens: Some(1_024),
            },
        ];
        let picked =
            select_by_locality_and_budget(&cands, LocalityRequirement::LocalOnly, 900, 512, 256);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].0.id, "local");
        assert_eq!(picked[0].1.expect("advice").chunk_tokens, 1_024);
        assert!(picked[0].1.expect("advice").fits_single_chunk);
    }
}
