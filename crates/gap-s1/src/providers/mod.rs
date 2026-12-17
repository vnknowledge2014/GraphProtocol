//! Multi-provider System-1 (`Laya` 0.6 / `Vega-U`, legacy `@receptron/laya`, TypeSafe `Jev` /
//! `Jev 1.16 LTSafe`, Google `Gemini Decision 1` / `Gemini Decision 2`) wire codecs and adapters
//! (`ADR-028`, `ADR-054`, `RTE-047`..`RTE-051`).

pub mod gemini;
pub mod http_client;
pub mod jev;
pub mod laya_serve;
pub mod receptron_laya;
pub mod types;

pub use gemini::{
    GEMINI_DECISION_1_DEFAULT_MODEL, GEMINI_DECISION_2_DEFAULT_MODEL,
    GEMINI_MAX_QUESTIONS_PER_CALL, GeminiDecisionBackend, GeminiDecisionConfig,
};
pub use http_client::{DecisionHttpResponse, DecisionHttpTransport, TcpHttpDecisionTransport};
pub use jev::{JEV_DEFAULT_MODEL, JEV_LTS_DEFAULT_MODEL, JevBackend, JevConfig};
pub use laya_serve::{
    LAYA_SERVE_DEFAULT_MODEL, LAYA_SERVE_ENGLISH_MODEL, LAYA_SERVE_MAX_CHOICE_OPTIONS,
    LAYA_SERVE_MULTILINGUAL_MODEL, LAYA_SERVE_TYPED_DECISIONS_MODEL, LAYA_SERVE_VEGA_HEAD_MAX_LEN,
    LAYA_SERVE_VEGA_HF_MODEL, LAYA_SERVE_VEGA_MODEL, LayaServeBackend, LayaServeConfig,
};
pub use receptron_laya::{
    RECEPTON_LAYA_DEFAULT_MODEL, ReceptronLayaBackend, ReceptronLayaConfig,
    resolve_receptron_laya_cache_dir,
};
pub use types::{
    AnswerCalibratedMeta, DecisionAnswer, DecisionBatchResponse, DecisionQuestion,
    MultiHeadDecisionBackend, QuestionKind, align_choice_probabilities_to_logits, prob_to_logit,
    softmax_logits,
};
