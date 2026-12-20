//! Official `NandhaKishorM/laya` `v0.6.0` / `Vega-U` (`laya-serve`, `POST /v1/systemone`) adapter
//! (`ADR-028`, `ADR-054`, `RTE-047`, `RTE-049`, `INV-15`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::secret::SecretString;
use gap_core::traits::BoxFuture;
use gap_net::tls::TlsClientConfig;
use gap_route::s1_adapter::DecisionBackend;
use gap_route::{GroupOption, SINK_OPTION_KEY, sanitize_default};

use crate::candle::sequence::DEFAULT_HEAD_MAX_LEN;
use crate::providers::http_client::{
    DecisionBatchParams, DecisionHttpTransport, TcpHttpDecisionTransport, apply_optional_tls,
    build_routing_questions, dispatch_decision_batch, resolve_provider_url,
};
use crate::providers::types::{
    DecisionAnswer, DecisionBatchResponse, DecisionQuestion, MultiHeadDecisionBackend,
    align_choice_probabilities_to_logits, prob_to_logit,
};

/// Default checkpoint / auto-routing model identifier accepted by `laya-serve` `v0.6.0`.
pub const LAYA_SERVE_DEFAULT_MODEL: &str = "convaiinnovations/laya";

/// Explicit English ModernBERT-large (`421M`) checkpoint selector for `laya-serve`.
pub const LAYA_SERVE_ENGLISH_MODEL: &str = "english";

/// Explicit multilingual mmBERT-base (`322M`, `100+` languages) checkpoint selector for `laya-serve`.
pub const LAYA_SERVE_MULTILINGUAL_MODEL: &str = "multilingual";

/// Explicit fine-tuned `laya-typed-decisions` (`421M`) checkpoint selector for `laya-serve`.
pub const LAYA_SERVE_TYPED_DECISIONS_MODEL: &str = "typed-decisions";

/// Short selector for the `Vega-U` (`14.3M` decision engine, `73,728` tokens) model in `laya-serve` `0.6.0`.
pub const LAYA_SERVE_VEGA_MODEL: &str = "vega";

/// Full Hugging Face repo identifier for `Vega-U`.
pub const LAYA_SERVE_VEGA_HF_MODEL: &str = "nandakishorm/vega-U";

/// Default single-pass choice option cap enforced by upstream `laya-serve` (HTTP `413` above cap).
pub const LAYA_SERVE_MAX_CHOICE_OPTIONS: usize = 100;

/// Context token window supported by `Vega-U` (`73,728` tokens).
pub const LAYA_SERVE_VEGA_HEAD_MAX_LEN: usize = 73_728;

/// Configuration for [`LayaServeBackend`] (`RTE-047`, `RTE-049`).
#[derive(Clone)]
pub struct LayaServeConfig {
    /// Base URL or full `/v1/systemone` URL (e.g. `http://127.0.0.1:8000` or `https://...`).
    pub endpoint: String,
    /// Model or checkpoint route selector (`convaiinnovations/laya` by default).
    pub model: String,
    /// Optional bearer credential (`LAYA_API_KEY`, redacted in `Debug` / errors per `INV-15`).
    pub api_key: Option<SecretString>,
    /// Optional server-side conformal abstention threshold in `[0.0, 1.0]`.
    pub min_confidence: Option<f64>,
    /// Optional per-request server token budget override (`64..=131_072`).
    pub max_len: Option<usize>,
    /// Encoder/context length budget reported to `gap-route`.
    pub head_max_len: usize,
    /// Default request timeout (`RTE-044`).
    pub io_timeout: Duration,
    /// Pluggable HTTP/HTTPS transport.
    pub transport: Arc<dyn DecisionHttpTransport>,
}

impl fmt::Debug for LayaServeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LayaServeConfig")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("min_confidence", &self.min_confidence)
            .field("max_len", &self.max_len)
            .field("head_max_len", &self.head_max_len)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl LayaServeConfig {
    /// Builds a strict `LayaServeConfig` blocking private/loopback/metadata IPs (`RTE-049`).
    #[must_use]
    pub fn strict(endpoint: impl Into<String>, api_key: Option<SecretString>) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: LAYA_SERVE_DEFAULT_MODEL.to_owned(),
            api_key,
            min_confidence: None,
            max_len: None,
            head_max_len: DEFAULT_HEAD_MAX_LEN,
            io_timeout: crate::sidecar::DEFAULT_SIDECAR_IO_TIMEOUT,
            transport: Arc::new(TcpHttpDecisionTransport::strict()),
        }
    }

    /// Builds a loopback-permitted `LayaServeConfig` for local `laya-serve` instances (`INV-17`).
    #[must_use]
    pub fn loopback(endpoint: impl Into<String>, api_key: Option<SecretString>) -> Self {
        Self {
            transport: Arc::new(TcpHttpDecisionTransport::loopback()),
            ..Self::strict(endpoint, api_key)
        }
    }

    /// Builds a strict `LayaServeConfig` targeting `Vega-U` (`model = "vega"`, `head_max_len = 73_728`).
    #[must_use]
    pub fn strict_vega(endpoint: impl Into<String>, api_key: Option<SecretString>) -> Self {
        Self::strict(endpoint, api_key).with_model(LAYA_SERVE_VEGA_MODEL)
    }

    /// Builds a loopback-permitted `LayaServeConfig` targeting `Vega-U` (`head_max_len = 73_728`).
    #[must_use]
    pub fn loopback_vega(endpoint: impl Into<String>, api_key: Option<SecretString>) -> Self {
        Self::loopback(endpoint, api_key).with_model(LAYA_SERVE_VEGA_MODEL)
    }

    /// Sets the `laya-serve` model selector and expands `head_max_len` for `Vega-U` checkpoints.
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        let model = model.into();
        let trimmed = model.trim();
        if (trimmed.eq_ignore_ascii_case(LAYA_SERVE_VEGA_MODEL)
            || trimmed.eq_ignore_ascii_case(LAYA_SERVE_VEGA_HF_MODEL)
            || trimmed.eq_ignore_ascii_case("vega-u"))
            && self.head_max_len == DEFAULT_HEAD_MAX_LEN
        {
            self.head_max_len = LAYA_SERVE_VEGA_HEAD_MAX_LEN;
        }
        self.model = model;
        self
    }

    /// Sets optional server-side `min_confidence` abstention threshold (`[0.0, 1.0]`).
    #[must_use]
    pub const fn with_min_confidence(mut self, min_confidence: Option<f64>) -> Self {
        self.min_confidence = min_confidence;
        self
    }

    /// Sets optional server-side `max_len` token budget override (`64..=131_072`).
    #[must_use]
    pub const fn with_max_len(mut self, max_len: Option<usize>) -> Self {
        self.max_len = max_len;
        self
    }

    /// Attaches a [`TlsClientConfig`] for `https://` endpoints when backed by [`TcpHttpDecisionTransport`] (`RTE-049`).
    #[must_use]
    pub fn with_tls(self, tls: TlsClientConfig) -> Self {
        self.with_optional_tls(Some(tls))
    }

    /// Attaches an optional [`TlsClientConfig`] for `https://` endpoints (`RTE-049`).
    #[must_use]
    pub fn with_optional_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        apply_optional_tls(&mut self.transport, tls);
        self
    }
}

/// Official `NandhaKishorM/laya` `0.6.0` / `Vega-U` `/v1/systemone` client implementing
/// [`DecisionBackend`] and multi-question (`choice`/`score`/`noul`) batch evaluation with
/// conformal prediction and abstention metadata (`ADR-028`, `ADR-054`, `RTE-047`, `RTE-049`).
#[derive(Clone)]
pub struct LayaServeBackend {
    config: LayaServeConfig,
    post_url: String,
    model_id: String,
}

impl fmt::Debug for LayaServeBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LayaServeBackend")
            .field("config", &self.config)
            .field("post_url", &self.post_url)
            .field("model_id", &self.model_id)
            .finish()
    }
}

impl LayaServeBackend {
    /// Constructs a validated [`LayaServeBackend`].
    #[must_use]
    pub fn new(config: LayaServeConfig) -> Self {
        let post_url = resolve_provider_url(&config.endpoint, "/v1/systemone");
        let model_id = format!("laya-serve:{}", config.model);
        Self {
            config,
            post_url,
            model_id,
        }
    }

    /// Evaluates multiple typed `choice`, `score`, and `noul` questions against `state` (`RTE-047`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] on invalid body controls, empty questions, egress rejection, HTTP error,
    /// timeout, or JSON schema mismatch.
    pub fn evaluate_questions(
        &self,
        state_json_or_text: &str,
        questions: &BTreeMap<String, DecisionQuestion>,
        timeout: Duration,
    ) -> GapResult<DecisionBatchResponse> {
        if let Some(mc) = self.config.min_confidence
            && !(0.0..=1.0).contains(&mc)
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "Laya 0.6 /v1/systemone: `min_confidence` must be finite and within [0.0, 1.0]",
            ));
        }
        if let Some(ml) = self.config.max_len
            && !(64..=131_072).contains(&ml)
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "Laya 0.6 /v1/systemone: `max_len` must be within 64..=131_072",
            ));
        }
        for (qid, q) in questions {
            if let DecisionQuestion::Choice { criteria, .. } = q
                && !(2..=LAYA_SERVE_MAX_CHOICE_OPTIONS).contains(&criteria.len())
            {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "Laya 0.6 /v1/systemone: CHOICE question `{qid}` requires 2..={LAYA_SERVE_MAX_CHOICE_OPTIONS} options (got {})",
                        criteria.len()
                    ),
                ));
            }
        }
        let auth_header = self
            .config
            .api_key
            .as_ref()
            .map(|s| format!("Bearer {}", s.expose_secret()));
        let headers: Vec<(&str, &str)> = match auth_header.as_deref() {
            Some(v) => vec![("Authorization", v)],
            None => Vec::new(),
        };
        let safe_state = sanitize_default(state_json_or_text);
        dispatch_decision_batch(
            self.config.transport.as_ref(),
            &DecisionBatchParams {
                post_url: &self.post_url,
                headers: &headers,
                model: &self.config.model,
                input_field: "state",
                state_json_or_text: &safe_state,
                questions,
                min_confidence: self.config.min_confidence,
                max_len: self.config.max_len,
                timeout,
                provider_label: "Laya 0.6 /v1/systemone",
            },
        )
    }
}

impl DecisionBackend for LayaServeBackend {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn head_max_len(&self) -> usize {
        self.config.head_max_len
    }

    fn score_choice<'a>(
        &'a self,
        state_jcs: &'a str,
        question: &'a str,
        options: &'a [GroupOption],
    ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
        let timeout = self.config.io_timeout;
        self.score_choice_with_timeout(state_jcs, question, options, timeout)
    }

    fn score_choice_with_timeout<'a>(
        &'a self,
        state_jcs: &'a str,
        question: &'a str,
        options: &'a [GroupOption],
        timeout: Duration,
    ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
        let this = self.clone();
        let state_owned = state_jcs.to_owned();
        let question_owned = question.to_owned();
        let options_owned = options.to_vec();
        crate::providers::http_client::spawn_bounded_blocking(move || {
            let questions = build_routing_questions(&question_owned, &options_owned);
            let batch = this.evaluate_questions(&state_owned, &questions, timeout)?;
            let meta_abstains = batch.answer_meta.get("route").is_some_and(|meta| {
                meta.abstain == Some(true) || meta.abstention.as_deref() == Some("abstained")
            });
            if batch.truncated || meta_abstains {
                if options_owned.iter().any(|o| o.key == SINK_OPTION_KEY) {
                    let floor = prob_to_logit(1e-6_f32);
                    let logits = options_owned
                        .iter()
                        .map(|o| {
                            if o.key == SINK_OPTION_KEY {
                                0.0_f32
                            } else {
                                floor
                            }
                        })
                        .collect();
                    return Ok(logits);
                }
                let reason = if batch.truncated {
                    "state was truncated"
                } else {
                    "provider signaled abstention"
                };
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("Laya 0.6 /v1/systemone failed closed: {reason}"),
                ));
            }
            let Some(DecisionAnswer::Choice { probabilities, .. }) = batch.answers.get("route")
            else {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "Laya 0.6 /v1/systemone response missing `choice` answer for `route`",
                ));
            };
            align_choice_probabilities_to_logits(&options_owned, probabilities)
        })
    }
}

impl MultiHeadDecisionBackend for LayaServeBackend {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn evaluate_batch(
        &self,
        state_jcs: &str,
        questions: &BTreeMap<String, DecisionQuestion>,
        timeout: Duration,
    ) -> GapResult<DecisionBatchResponse> {
        let mut resp = self.evaluate_questions(state_jcs, questions, timeout)?;
        resp.output_tokens = 0;
        Ok(resp)
    }
}
