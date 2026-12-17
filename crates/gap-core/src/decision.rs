//! Non-generative System-1 decision types (`Choice`, `Score`, `Noul`) and the `L0` service trait
//! shared across `gap-core`, `gap-transport`, `gap-s1`, and `gap-server` (`GQL-025`, `RTE-050`,
//! `INV-17`, `ADR-046`).

use serde::{Deserialize, Serialize};

use crate::context::RequestContext;
use crate::error::GapResult;
use crate::traits::BoxFuture;

/// Supported single-pass non-generative question kinds exposed by `Query.gap.decide` (`GQL-025`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionQuestionKind {
    /// Single-select classification across `2..=32` labeled criteria.
    Choice,
    /// Ordered rubric rating across `2..=32` progressive descriptions (`[0..n]` / normalized).
    Score,
    /// Binary calibrated truth predicate (`noul: P(true)` + `yes: bool`).
    Noul,
}

/// Overall batch status returned by `Query.gap.decide` (`GQL-025`, `INV-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionStatus {
    /// System-1 model evaluated every question in the batch (`output_tokens == 0`).
    Completed,
    /// System-1 backend timed out or failed; gateway degraded cleanly (`INV-17`).
    Degraded,
    /// System-1 router is disabled in configuration (`INV-17`).
    Unavailable,
}

/// One labeled criterion option passed to a `CHOICE` or `SCORE` decision question (`GQL-025`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionCriterionInput {
    /// Short key identifying this option or rubric level.
    pub key: String,
    /// Concise human-readable description evaluated by the System-1 model.
    pub description: String,
}

/// Sanitized single decision question inside [`DecideBatchRequest`] (`GQL-025`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionQuestionInput {
    /// Unique caller-chosen identifier within the batch.
    pub key: String,
    /// Question type (`CHOICE`, `SCORE`, or `NOUL`).
    pub kind: DecisionQuestionKind,
    /// Sanitized instructions/predicate text.
    pub instructions: String,
    /// Ordered criteria (`>= 2` for `CHOICE`/`SCORE`, empty or 2-entry `true`/`false` criteria for `NOUL`).
    pub criteria: Vec<DecisionCriterionInput>,
}

/// Bounded, sanitized request submitted to [`DecisionEvaluationService::evaluate_decisions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideBatchRequest {
    /// Sanitized canonical JSON representation of `DecideInput.state` (`<= 32_768` bytes).
    pub state_jcs: String,
    /// Sanitized questions (`1..=64` items).
    pub questions: Vec<DecisionQuestionInput>,
}

/// Per-option probability distribution entry returned in [`DecisionAnswerView::probabilities`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionProbabilityView {
    /// Criterion or rubric key.
    pub key: String,
    /// Calibrated probability mass in `[0.0, 1.0]`.
    pub probability: f32,
}

/// Typed answer for one question in `DecisionBatch.answers` (`GQL-025`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionAnswerView {
    /// Echoed question key.
    pub key: String,
    /// Question kind (`CHOICE`, `SCORE`, `NOUL`).
    pub kind: DecisionQuestionKind,
    /// Selected criterion key when `kind == CHOICE`.
    pub choice: Option<String>,
    /// Expected rubric score when `kind == SCORE`.
    pub score: Option<f32>,
    /// Calibrated truth probability `P(true)` when `kind == NOUL`.
    pub noul: Option<f32>,
    /// Boolean projection (`noul >= threshold`) when `kind == NOUL`.
    pub yes: Option<bool>,
    /// Calibrated confidence score in `[0.0, 1.0]`.
    pub confidence: f32,
    /// Full calibrated option probability distribution.
    pub probabilities: Vec<DecisionProbabilityView>,
}

/// Complete `Query.gap.decide` response payload (`GQL-025`, `INV-17`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionBatchView {
    /// Batch execution status (`COMPLETED`, `DEGRADED`, or `UNAVAILABLE`).
    pub status: DecisionStatus,
    /// Underlying System-1 model identifier (or `"none"` when disabled).
    pub model: String,
    /// Active gateway router identifier (`"baseline"` or `"s1:<model>"`).
    pub router: String,
    /// Input tokens processed by System-1.
    pub input_tokens: u64,
    /// Prose tokens generated (strictly `0` for non-generative System-1 models, `GQL-025`).
    pub output_tokens: u64,
    /// Ordered answers matching input questions.
    pub answers: Vec<DecisionAnswerView>,
    /// Optional non-fatal degradation/unavailable explanation (`INV-17`).
    pub warning: Option<String>,
}

/// Object-safe `L0` service contract executing `Query.gap.decide` (`GQL-025`, `INV-17`, `ARC-002`).
pub trait DecisionEvaluationService: Send + Sync + std::fmt::Debug {
    /// Evaluates a bounded, sanitized decision batch without generating prose tokens.
    fn evaluate_decisions<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: DecideBatchRequest,
    ) -> BoxFuture<'a, GapResult<DecisionBatchView>>;
}

/// Default [`DecisionEvaluationService`] returned when System-1 is disabled (`INV-17`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledDecisionService;

impl DecisionEvaluationService for DisabledDecisionService {
    fn evaluate_decisions<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _req: DecideBatchRequest,
    ) -> BoxFuture<'a, GapResult<DecisionBatchView>> {
        Box::pin(async {
            Ok(DecisionBatchView {
                status: DecisionStatus::Unavailable,
                model: "none".to_owned(),
                router: "baseline".to_owned(),
                input_tokens: 0,
                output_tokens: 0,
                answers: Vec::new(),
                warning: Some(
                    "System-1 decision router is disabled; configure [router].provider to enable Query.gap.decide (INV-17)"
                        .to_owned(),
                ),
            })
        })
    }
}
