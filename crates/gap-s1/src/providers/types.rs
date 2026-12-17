//! Shared typed decision-model primitives (`Choice`, `Score`, `Noul`) and log-odds helpers
//! (`ADR-028`, `RTE-047`, `RTE-048`).

use std::collections::BTreeMap;
use std::time::Duration;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_route::GroupOption;

/// Supported single-pass non-generative question types across Laya, Jev, and Gemini Decision 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionKind {
    /// Select exactly one mutually exclusive option from criteria.
    Choice,
    /// Rate input against an ordered rubric scale.
    Score,
    /// Binary calibrated yes/no predicate (`P(true)`).
    Noul,
}

impl QuestionKind {
    /// Wire `"type"` string used by `@receptron/laya`, `Jev`, and `gemini-decision-1`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Choice => "choice",
            Self::Score => "score",
            Self::Noul => "noul",
        }
    }
}

/// Typed question submitted to a multi-head System-1 decision model (`RTE-047`, `RTE-048`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionQuestion {
    /// Select one option from `(key, description)` pairs.
    Choice {
        /// Question or selection prompt.
        instructions: String,
        /// Ordered option keys paired with criteria descriptions.
        criteria: Vec<(String, String)>,
    },
    /// Score against an ordered sequence of rubric labels (lowest to highest).
    Score {
        /// Scoring prompt.
        instructions: String,
        /// Ordered level descriptions.
        criteria: Vec<String>,
    },
    /// Binary yes/no evaluation returning calibrated probability `P(true)`.
    Noul {
        /// Predicate statement/question.
        instructions: String,
    },
    /// Binary yes/no evaluation with explicit `"true"` / `"false"` criteria (`RTE-047`).
    NoulWithCriteria {
        /// Predicate statement/question.
        instructions: String,
        /// Criterion description for the `"true"` / affirmative outcome.
        true_criteria: String,
        /// Criterion description for the `"false"` / negative outcome.
        false_criteria: String,
    },
}

impl DecisionQuestion {
    /// Builds a [`DecisionQuestion::NoulWithCriteria`] predicate with explicit `"true"` and
    /// `"false"` criteria (`RTE-047`).
    #[must_use]
    pub fn noul_with_criteria(
        instructions: impl Into<String>,
        true_criteria: impl Into<String>,
        false_criteria: impl Into<String>,
    ) -> Self {
        Self::NoulWithCriteria {
            instructions: instructions.into(),
            true_criteria: true_criteria.into(),
            false_criteria: false_criteria.into(),
        }
    }

    /// Returns the wire question kind.
    #[must_use]
    pub const fn kind(&self) -> QuestionKind {
        match self {
            Self::Choice { .. } => QuestionKind::Choice,
            Self::Score { .. } => QuestionKind::Score,
            Self::Noul { .. } | Self::NoulWithCriteria { .. } => QuestionKind::Noul,
        }
    }
}

/// Parsed typed answer for one named decision question (`RTE-047`, `RTE-048`).
#[derive(Debug, Clone, PartialEq)]
pub enum DecisionAnswer {
    /// Single-select choice answer with per-option probabilities.
    Choice {
        /// Selected option key.
        choice: String,
        /// Probability mass assigned to each option key.
        probabilities: Vec<(String, f32)>,
        /// Calibrated answer confidence (`max` probability or vendor `confidence`).
        confidence: f32,
    },
    /// Ordered rubric rating answer.
    Score {
        /// Probability-weighted expected score.
        score: f32,
        /// Optional level index legend (`"0"`, `"1"`, ..., or `"selected"` when returned as a single string).
        legend: Vec<(String, String)>,
        /// Per-level probability distribution.
        probabilities: Vec<(String, f32)>,
        /// Model-reported confidence.
        confidence: f32,
    },
    /// Binary `noul` answer.
    Noul {
        /// Calibrated probability `P(true)` in `[0.0, 1.0]`.
        noul: f32,
        /// Confidence score (defaults to `max(p, 1 - p)` if omitted).
        confidence: f32,
    },
}

/// Optional conformal prediction and abstention metadata returned by calibrated System-1 servers
/// such as `Laya 0.6.0` / `Vega-U` (`laya-serve`) (`RTE-047`, `ADR-054`).
///
/// NOTE: `unbound` is strictly an informational out-of-distribution flag from the server and MUST
/// NOT be used as a standalone routing gate.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AnswerCalibratedMeta {
    /// Conformal prediction set labels returned by the provider (empty if omitted).
    pub prediction_set: Vec<String>,
    /// Provider-reported abstention decision (`true` when confidence falls below threshold).
    pub abstain: Option<bool>,
    /// Informational OOD flag from upstream Laya/Vega-U (never use alone for routing decisions).
    pub unbound: Option<bool>,
    /// Upstream routing hint (`"auto"` or `"review"`).
    pub route: Option<String>,
    /// Optional human-readable explanation for `route`.
    pub route_reason: Option<String>,
    /// Provider-reported low-confidence flag.
    pub low_confidence: Option<bool>,
    /// Conformal abstention state (`"passed"`, `"abstained"`, or `"unevaluated"`).
    pub abstention: Option<String>,
    /// Effective abstention confidence threshold echoed by the provider.
    pub abstention_threshold: Option<f32>,
}

/// Aggregated response from a multi-question single-pass System-1 evaluation (`RTE-047`, `RTE-048`).
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionBatchResponse {
    /// Model identifier echoed by the backend.
    pub model: String,
    /// Map from question key to typed parsed answer.
    pub answers: BTreeMap<String, DecisionAnswer>,
    /// Input token count reported by provider (`0` if omitted).
    pub input_tokens: u64,
    /// Generated prose tokens (always `0` for non-generative Decision APIs).
    pub output_tokens: u64,
    /// Optional per-question conformal/abstention metadata keyed by question id (`RTE-047`).
    pub answer_meta: BTreeMap<String, AnswerCalibratedMeta>,
    /// Optional resolved sub-model reported by a routing gateway such as `laya-serve` `routing.model`.
    pub routing_model: Option<String>,
    /// Whether the provider reported state truncation (`usage.truncated`).
    pub truncated: bool,
    /// Count of state tokens dropped due to context truncation (`usage.state_tokens_dropped`).
    pub state_tokens_dropped: u64,
}

/// Converts a calibrated probability `p in [0.0, 1.0]` into raw log-odds `ln(clamp(p, 1e-6, 1.0))`
/// so `gap-route` can apply its own temperature scaling (`RTE-041`, `RTE-047`).
#[must_use]
pub fn prob_to_logit(p: f32) -> f32 {
    let clean = if p.is_finite() { p } else { 1e-6 };
    clean.clamp(1e-6_f32, 1.0_f32).ln()
}

/// Maps `(option_key, probability)` pairs aligned 1:1 with `options` into raw logits (`RTE-041`).
///
/// # Errors
///
/// Returns [`ErrorCode::DiscoveryDegraded`] if any option key is missing from `probabilities`
/// or carries a non-finite value.
pub fn align_choice_probabilities_to_logits(
    options: &[GroupOption],
    probabilities: &[(String, f32)],
) -> GapResult<Vec<f32>> {
    if options.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "cannot align probabilities for empty options slice",
        ));
    }
    let mut logits = Vec::with_capacity(options.len());
    for opt in options {
        let Some((_, prob)) = probabilities.iter().find(|(k, _)| k == &opt.key) else {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "decision provider response missing probability for option key `{}`",
                    opt.key
                ),
            ));
        };
        if !prob.is_finite() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "decision provider returned non-finite probability for `{}`",
                    opt.key
                ),
            ));
        }
        logits.push(prob_to_logit(*prob));
    }
    Ok(logits)
}

/// Multi-head System-1 backend evaluating typed `Choice`, `Score`, and `Noul` batches in a
/// single non-generative pass (`output_tokens == 0`, `GQL-025`, `RTE-050`).
pub trait MultiHeadDecisionBackend: Send + Sync + std::fmt::Debug {
    /// Model identifier reported in `DecisionBatchResponse.model`.
    fn model_id(&self) -> &str;

    /// Evaluates `questions` against canonical JSON/text `state_jcs` within `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] on invalid inputs, transport/provider errors, or timeouts.
    fn evaluate_batch(
        &self,
        state_jcs: &str,
        questions: &BTreeMap<String, DecisionQuestion>,
        timeout: Duration,
    ) -> GapResult<DecisionBatchResponse>;
}

/// Numerically stable softmax helper shared by [`MultiHeadDecisionBackend`] implementations.
#[must_use]
pub fn softmax_logits(logits: &[f32]) -> Vec<f32> {
    if logits.is_empty() {
        return Vec::new();
    }
    let max_logit = logits
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .fold(f32::NEG_INFINITY, f32::max);
    if !max_logit.is_finite() {
        let uniform = 1.0_f32 / (logits.len() as f32);
        return vec![uniform; logits.len()];
    }
    let exps: Vec<f32> = logits
        .iter()
        .map(|&z| {
            if z.is_finite() {
                (z - max_logit).exp()
            } else {
                0.0
            }
        })
        .collect();
    let sum: f32 = exps.iter().sum();
    if sum <= 0.0 || !sum.is_finite() {
        let uniform = 1.0_f32 / (logits.len() as f32);
        return vec![uniform; logits.len()];
    }
    exps.into_iter().map(|e| e / sum).collect()
}

pub(crate) fn choice_answer_from_logits(
    criteria: &[(String, String)],
    logits: &[f32],
) -> DecisionAnswer {
    let probs = softmax_logits(logits);
    let mut best_idx = 0usize;
    let mut best_p = f32::NEG_INFINITY;
    let mut prob_pairs = Vec::with_capacity(criteria.len());
    for (idx, ((k, _), p)) in criteria.iter().zip(probs.iter().copied()).enumerate() {
        if p > best_p {
            best_p = p;
            best_idx = idx;
        }
        prob_pairs.push((k.clone(), p));
    }
    let choice = criteria
        .get(best_idx)
        .map(|(k, _)| k.clone())
        .unwrap_or_default();
    DecisionAnswer::Choice {
        choice,
        probabilities: prob_pairs,
        confidence: best_p.clamp(0.0, 1.0),
    }
}

pub(crate) fn score_answer_from_logits(criteria: &[String], logits: &[f32]) -> DecisionAnswer {
    let probs = softmax_logits(logits);
    let mut score = 0.0_f32;
    let mut max_p = 0.0_f32;
    let mut legend = Vec::with_capacity(criteria.len());
    let mut prob_pairs = Vec::with_capacity(criteria.len());
    for (idx, (desc, p)) in criteria.iter().zip(probs.iter().copied()).enumerate() {
        score += ((idx + 1) as f32) * p;
        if p > max_p {
            max_p = p;
        }
        let lvl_key = idx.to_string();
        legend.push((lvl_key.clone(), desc.clone()));
        prob_pairs.push((lvl_key, p));
    }
    DecisionAnswer::Score {
        score,
        legend,
        probabilities: prob_pairs,
        confidence: max_p.clamp(0.0, 1.0),
    }
}

pub(crate) fn noul_answer_from_logits(logits: &[f32]) -> DecisionAnswer {
    let probs = softmax_logits(logits);
    let noul = probs.first().copied().unwrap_or(0.5).clamp(0.0, 1.0);
    DecisionAnswer::Noul {
        noul,
        confidence: noul.max(1.0 - noul),
    }
}

pub(crate) fn noul_prompt_and_options(
    instructions: &str,
    criteria: Option<(&str, &str)>,
) -> (String, [GroupOption; 2]) {
    match criteria {
        None => (
            instructions.to_owned(),
            [
                GroupOption {
                    key: "yes".to_owned(),
                    text: "affirmative true supported".to_owned(),
                    prior: 0.0,
                },
                GroupOption {
                    key: "no".to_owned(),
                    text: "negative false unsupported".to_owned(),
                    prior: 0.0,
                },
            ],
        ),
        Some((true_criteria, false_criteria)) => {
            let prompt = format!("{instructions} (true: {true_criteria}; false: {false_criteria})");
            let yes_text = if true_criteria.trim().is_empty() {
                "affirmative true supported".to_owned()
            } else {
                true_criteria.to_owned()
            };
            let no_text = if false_criteria.trim().is_empty() {
                "negative false unsupported".to_owned()
            } else {
                false_criteria.to_owned()
            };
            (
                prompt,
                [
                    GroupOption {
                        key: "yes".to_owned(),
                        text: yes_text,
                        prior: 0.0,
                    },
                    GroupOption {
                        key: "no".to_owned(),
                        text: no_text,
                        prior: 0.0,
                    },
                ],
            )
        }
    }
}
