//! Empirical calibration reconciliation between peer-claimed SLOs and live [`TelemetrySlot`]
//! observations (`PROF-004`, `ARC-002`, `INV-02`).
//!
//! Prevents capability spoofing: peer-claimed `latency_slo_ms` and `reliability_bps` are never
//! trusted over slower or less reliable observed EWMA metrics.

use crate::slot::{SlotView, TelemetrySlot};
use crate::time::Now;

/// Default multiplicative tolerance applied to `claimed_latency_slo_ms` before flagging drift.
pub const DEFAULT_LATENCY_TOLERANCE_FACTOR: f64 = 1.25;

/// Default reliability margin in basis points (`100 bps = 1.00%`) before flagging drift.
pub const DEFAULT_RELIABILITY_MARGIN_BPS: u16 = 100;

/// Severe violation multiplier above which a claim is classified as [`SloVerdict::Spoofed`].
pub const SPOOF_LATENCY_MULTIPLIER: f64 = 2.0;

/// Severe error-budget violation multiplier above which a reliability claim is [`SloVerdict::Spoofed`].
pub const SPOOF_RELIABILITY_MULTIPLIER: u32 = 2;

/// Peer-claimed SLO bounds extracted from an advertised `RuntimeProfile` (`PROF-004`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClaimedSlo {
    /// Peer-claimed latency SLO in milliseconds (must be finite and `> 0.0` when present).
    pub claimed_latency_slo_ms: Option<f64>,
    /// Peer-claimed reliability in basis points (`0..=10_000`, e.g. `9_950` = `99.50%`).
    pub claimed_reliability_bps: Option<u16>,
    /// Multiplicative latency tolerance before flagging drift (`>= 1.0`).
    pub tolerance_factor: f64,
    /// Additive reliability drift tolerance in basis points.
    pub reliability_margin_bps: u16,
}

impl Default for ClaimedSlo {
    fn default() -> Self {
        Self {
            claimed_latency_slo_ms: None,
            claimed_reliability_bps: None,
            tolerance_factor: DEFAULT_LATENCY_TOLERANCE_FACTOR,
            reliability_margin_bps: DEFAULT_RELIABILITY_MARGIN_BPS,
        }
    }
}

/// Classification produced by reconciling a peer's claimed SLO against live observations (`PROF-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SloVerdict {
    /// No observed EWMA samples exist yet; claim cannot be verified.
    InsufficientEvidence,
    /// Observed metrics agree with the peer-claimed SLO within tolerance.
    Consistent,
    /// Observed metrics exceed claimed bounds beyond tolerance; routing uses observed values.
    Drifted,
    /// Claim is invalid or severely contradicted by observed metrics (capability spoofing risk).
    Spoofed,
}

/// Result of cross-checking a peer's claimed SLO against a live [`TelemetrySlot`] (`PROF-004`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CalibrationReconciliation {
    /// Overall consistency/spoofing verdict.
    pub verdict: SloVerdict,
    /// Latency estimate in milliseconds safe for routing (observed EWMA always wins when present).
    pub effective_latency_ms: Option<f64>,
    /// Reliability estimate in basis points (`min(claimed, observed)` when both exist).
    pub effective_reliability_bps: Option<u16>,
    /// Observed EWMA latency in milliseconds, if available.
    pub observed_latency_ms: Option<f64>,
    /// Observed reliability in basis points (`(1 - error_rate) * 10_000`), if available.
    pub observed_reliability_bps: Option<u16>,
    /// `true` when claimed latency is invalid or severely undercut by observed EWMA.
    pub latency_spoof_detected: bool,
    /// `true` when claimed reliability is invalid or severely undercut by observed error rate.
    pub reliability_spoof_detected: bool,
}

/// Reconciles `claimed` against live EWMA state read lock-free from `slot` at `now` (`PROF-004`, `INV-02`).
#[must_use]
pub fn reconcile_claimed_slo(
    claimed: &ClaimedSlo,
    slot: &TelemetrySlot,
    now: Now,
) -> CalibrationReconciliation {
    reconcile_slot_view(claimed, slot.view(now))
}

/// Reconciles `claimed` against a point-in-time [`SlotView`] (`PROF-004`).
#[must_use]
pub fn reconcile_slot_view(claimed: &ClaimedSlo, view: SlotView) -> CalibrationReconciliation {
    let tolerance = if claimed.tolerance_factor.is_finite() && claimed.tolerance_factor >= 1.0 {
        claimed.tolerance_factor
    } else {
        DEFAULT_LATENCY_TOLERANCE_FACTOR
    };

    let observed_latency_ms = view
        .latency_us
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|us| f64::from(us) / 1_000.0);
    let observed_reliability_bps = view
        .error_rate
        .filter(|e| e.is_finite())
        .map(|err| ((1.0 - f64::from(err.clamp(0.0, 1.0))) * 10_000.0).round() as u16);

    let mut latency_spoof_detected = false;
    let mut latency_drifted = false;
    let valid_claimed_latency = match claimed.claimed_latency_slo_ms {
        Some(v) if v.is_finite() && v > 0.0 => Some(v),
        Some(_) => {
            latency_spoof_detected = true;
            None
        }
        None => None,
    };

    if let (Some(c_ms), Some(o_ms)) = (valid_claimed_latency, observed_latency_ms) {
        if o_ms > c_ms * SPOOF_LATENCY_MULTIPLIER {
            latency_spoof_detected = true;
        } else if o_ms > c_ms * tolerance {
            latency_drifted = true;
        }
    }

    let mut reliability_spoof_detected = false;
    let mut reliability_drifted = false;
    let valid_claimed_rel = match claimed.claimed_reliability_bps {
        Some(bps) if bps <= 10_000 => Some(bps),
        Some(_) => {
            reliability_spoof_detected = true;
            None
        }
        None => None,
    };

    if let (Some(c_bps), Some(o_bps)) = (valid_claimed_rel, observed_reliability_bps) {
        let shortfall = c_bps.saturating_sub(o_bps);
        let severe_limit =
            u32::from(claimed.reliability_margin_bps).saturating_mul(SPOOF_RELIABILITY_MULTIPLIER);
        if u32::from(shortfall) > severe_limit {
            reliability_spoof_detected = true;
        } else if shortfall > claimed.reliability_margin_bps {
            reliability_drifted = true;
        }
    }

    // Never trust a peer-claimed faster latency or higher reliability over observed telemetry.
    let effective_latency_ms = match (observed_latency_ms, valid_claimed_latency) {
        (Some(obs), Some(clm)) => Some(obs.max(clm)),
        (Some(obs), None) => Some(obs),
        (None, Some(clm)) => Some(clm),
        (None, None) => None,
    };
    let effective_reliability_bps = match (observed_reliability_bps, valid_claimed_rel) {
        (Some(obs), Some(clm)) => Some(obs.min(clm)),
        (Some(obs), None) => Some(obs),
        (None, Some(clm)) => Some(clm),
        (None, None) => None,
    };

    let verdict = if latency_spoof_detected || reliability_spoof_detected {
        SloVerdict::Spoofed
    } else if observed_latency_ms.is_none() && observed_reliability_bps.is_none() {
        SloVerdict::InsufficientEvidence
    } else if latency_drifted || reliability_drifted {
        SloVerdict::Drifted
    } else {
        SloVerdict::Consistent
    };

    CalibrationReconciliation {
        verdict,
        effective_latency_ms,
        effective_reliability_bps,
        observed_latency_ms,
        observed_reliability_bps,
        latency_spoof_detected,
        reliability_spoof_detected,
    }
}

/// Returns the conservative routing latency estimate combining observed EWMA and peer claim (`PROF-004`).
#[must_use]
pub fn effective_routing_latency_ms(
    claimed_latency_slo_ms: Option<f64>,
    view: SlotView,
) -> Option<f64> {
    let claimed = ClaimedSlo {
        claimed_latency_slo_ms,
        ..ClaimedSlo::default()
    };
    reconcile_slot_view(&claimed, view).effective_latency_ms
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::slot::{Outcome, SlotParams};
    use crate::sync::Arc;

    fn make_slot() -> TelemetrySlot {
        TelemetrySlot::new(SlotParams {
            max_in_flight: 16,
            default_timeout_ms: 2_000,
            label: Arc::from("peer-a"),
        })
    }

    // spec: PROF-004
    #[test]
    fn prof_004_reconcile_detects_spoofed_latency_and_prefers_observed_ewma() {
        let slot = make_slot();
        let t0 = Now::from_ms(0);
        // Peer claims 10 ms SLO and 99.90% reliability with no history -> InsufficientEvidence.
        let claimed = ClaimedSlo {
            claimed_latency_slo_ms: Some(10.0),
            claimed_reliability_bps: Some(9_990),
            ..ClaimedSlo::default()
        };
        let empty = reconcile_claimed_slo(&claimed, &slot, t0);
        assert_eq!(empty.verdict, SloVerdict::InsufficientEvidence);

        // Observed 12 ms with 0% errors is within 1.25x tolerance -> Consistent.
        slot.record(Outcome::Ok, Duration::from_millis(12), t0);
        let ok = reconcile_claimed_slo(&claimed, &slot, t0);
        assert_eq!(ok.verdict, SloVerdict::Consistent);
        assert_eq!(ok.effective_latency_ms, Some(12.0));
        assert_eq!(ok.effective_reliability_bps, Some(9_990));

        // Observed 15 ms (> 12.5 ms, <= 20 ms) -> Drifted.
        let drifted_slot = make_slot();
        drifted_slot.record(Outcome::Ok, Duration::from_millis(15), t0);
        let drifted = reconcile_claimed_slo(&claimed, &drifted_slot, t0);
        assert_eq!(drifted.verdict, SloVerdict::Drifted);
        assert_eq!(drifted.effective_latency_ms, Some(15.0));

        // Observed 120 ms (12x claimed) -> Spoofed; effective latency uses observed 120 ms!
        let spoof_slot = make_slot();
        spoof_slot.record(Outcome::Ok, Duration::from_millis(120), t0);
        let spoofed = reconcile_claimed_slo(&claimed, &spoof_slot, t0);
        assert_eq!(spoofed.verdict, SloVerdict::Spoofed);
        assert!(spoofed.latency_spoof_detected);
        assert_eq!(spoofed.effective_latency_ms, Some(120.0));
        assert_eq!(
            effective_routing_latency_ms(Some(10.0), spoof_slot.view(t0)),
            Some(120.0)
        );
    }

    // spec: PROF-004
    #[test]
    fn prof_004_reconcile_detects_spoofed_reliability_and_invalid_claims() {
        let slot = make_slot();
        let t0 = Now::from_ms(0);
        slot.record(Outcome::Ok, Duration::from_millis(5), t0);
        // Push observed error rate to 0.50 after one 30s half-life.
        let t1 = Now::from_ms(30_000);
        slot.record(Outcome::Failure, Duration::from_millis(5), t1);

        let claimed = ClaimedSlo {
            claimed_latency_slo_ms: Some(10.0),
            claimed_reliability_bps: Some(9_900),
            ..ClaimedSlo::default()
        };
        let res = reconcile_claimed_slo(&claimed, &slot, t1);
        assert_eq!(res.verdict, SloVerdict::Spoofed);
        assert!(res.reliability_spoof_detected);
        assert_eq!(res.effective_reliability_bps, Some(5_000));

        let invalid = ClaimedSlo {
            claimed_latency_slo_ms: Some(f64::NAN),
            claimed_reliability_bps: Some(15_000),
            ..ClaimedSlo::default()
        };
        let bad = reconcile_claimed_slo(&invalid, &slot, t1);
        assert_eq!(bad.verdict, SloVerdict::Spoofed);
        assert!(bad.latency_spoof_detected);
        assert!(bad.reliability_spoof_detected);
    }
}
