//! HTTP `/v1/systemone` sidecar backend and golden-oracle harness (`ADR-005`, `RTE-041`, `RTE-044`, `WP-M5-06`).
//!
//! Designed to speak directly to local or remote `/v1/systemone` (single) and
//! `/v1/systemone/batch` endpoints compatible with `omni decide --endpoint` and `LoopbackSidecarServer`.

pub mod egress;
pub mod protocol;
pub mod server;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::traits::BoxFuture;
use gap_net::{GapNetError, HttpClient, HttpRequest as NetHttpRequest};
use gap_route::s1_adapter::DecisionBackend;
use gap_route::{GroupOption, SINK_OPTION_KEY, SINK_OPTION_TEXT, sanitize_default};
use gap_sec::egress::EgressPolicy;
use http::header::{ACCEPT, CONTENT_TYPE};

use crate::candle::sequence::DEFAULT_HEAD_MAX_LEN;
use crate::providers::types::{
    choice_answer_from_logits, noul_answer_from_logits, noul_prompt_and_options,
    score_answer_from_logits,
};
use crate::providers::{DecisionBatchResponse, DecisionQuestion, MultiHeadDecisionBackend};
pub use egress::{EgressGuardHook, GapSecEgressHook, ParsedEndpoint, resolve_and_validate};
pub use protocol::{
    DEFAULT_MAX_RESPONSE_BYTES, HttpResponseFrame, MAX_HTTP_HEADER_BYTES, SystemOneBatchRequest,
    SystemOneBatchResponse, SystemOneRequest, SystemOneResponse, serialize_json_value,
};
pub use server::LoopbackSidecarServer;

/// Default TCP connect timeout for sidecar requests (`200 ms`).
pub const DEFAULT_SIDECAR_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);

/// Default total per-request inference timeout (`400 ms`, `RTE-044`).
pub const DEFAULT_SIDECAR_IO_TIMEOUT: Duration = Duration::from_millis(400);

/// Configuration for [`HttpSidecar`].
#[derive(Debug, Clone)]
pub struct SidecarConfig {
    /// Base HTTP endpoint (`http://127.0.0.1:8080` or `http://host:port/v1/systemone`).
    pub endpoint: String,
    /// Stable model identifier included in logs/metrics and calibration version keys.
    pub model_id: String,
    /// Encoder max sequence length (`head_max_len`, default `512` per `RTE-042`).
    pub head_max_len: usize,
    /// Maximum TCP connect timeout (`RTE-044`).
    pub connect_timeout: Duration,
    /// Default HTTP write+read timeout (`RTE-044`).
    pub io_timeout: Duration,
    /// Maximum allowed HTTP response body in bytes (`DEFAULT_MAX_RESPONSE_BYTES`).
    pub max_response_bytes: usize,
    /// Fail-closed egress policy invoked prior to every socket connection (`SEC-*` SSRF guard).
    pub egress_guard: Arc<dyn EgressGuardHook>,
}

impl SidecarConfig {
    /// Builds a strict configuration pointing at `endpoint` (blocks loopback & private IPs unless changed).
    #[must_use]
    pub fn strict(endpoint: impl Into<String>) -> Self {
        let ep = endpoint.into();
        let model_id = format!("http-sidecar:{ep}");
        Self {
            endpoint: ep,
            model_id,
            head_max_len: DEFAULT_HEAD_MAX_LEN,
            connect_timeout: DEFAULT_SIDECAR_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_SIDECAR_IO_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            egress_guard: GapSecEgressHook::strict().into_hook(),
        }
    }

    /// Builds a local loopback-permitted configuration (`omni decide --endpoint` / golden tests).
    #[must_use]
    pub fn loopback(endpoint: impl Into<String>) -> Self {
        let mut cfg = Self::strict(endpoint);
        cfg.egress_guard = GapSecEgressHook::for_loopback_endpoint(&cfg.endpoint).into_hook();
        cfg
    }
}

/// Synchronous-over-`TcpStream` `/v1/systemone` HTTP client implementing [`DecisionBackend`]
/// (`RTE-041`, `RTE-044`).
#[derive(Debug, Clone)]
pub struct HttpSidecar {
    config: SidecarConfig,
    parsed: ParsedEndpoint,
}

impl HttpSidecar {
    /// Constructs a validated [`HttpSidecar`], rejecting invalid endpoints immediately.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if `config.endpoint` violates URL syntax or static host egress rules.
    pub fn new(config: SidecarConfig) -> GapResult<Self> {
        let parsed = ParsedEndpoint::parse(&config.endpoint)?;
        Ok(Self { config, parsed })
    }

    /// Borrows the parsed endpoint components.
    #[must_use]
    pub const fn endpoint(&self) -> &ParsedEndpoint {
        &self.parsed
    }

    /// Executes a single `POST /v1/systemone` request bounded by `timeout` (`RTE-041`, `RTE-044`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] on egress denial, connect/read/write timeout, non-200 HTTP status,
    /// response size overflow, or JSON/logit mismatch.
    pub fn score_choice_sync(
        &self,
        state_jcs: &str,
        question: &str,
        options: &[GroupOption],
        timeout: Duration,
    ) -> GapResult<Vec<f32>> {
        if options.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "cannot invoke /v1/systemone with empty options",
            ));
        }

        let payload = build_request(state_jcs, question, options);
        let body = payload.to_json_string();
        let path = self.parsed.request_path("/v1/systemone");
        let frame = self.post_json(&path, &body, timeout)?;
        if frame.status_code != 200 {
            let scrubbed = crate::providers::http_client::scrub_error_snippet(&frame.body, &[]);
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "/v1/systemone returned HTTP {}: {scrubbed}",
                    frame.status_code
                ),
            ));
        }
        let decoded = SystemOneResponse::parse(&frame.body, options.len())?;
        Ok(decoded.logits)
    }

    /// Executes a batched `POST /v1/systemone/batch` request bounded by `timeout` (`RTE-041`, `RTE-044`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if any item has empty options, egress blocks the endpoint, I/O times
    /// out, or batch result count/logit lengths mismatch.
    pub fn score_choice_batch(
        &self,
        items: &[(&str, &str, &[GroupOption])],
        timeout: Duration,
    ) -> GapResult<Vec<Vec<f32>>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut reqs = Vec::with_capacity(items.len());
        let mut expected_lens = Vec::with_capacity(items.len());
        for &(state_jcs, question, options) in items {
            if options.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "cannot include empty options entry in /v1/systemone/batch",
                ));
            }
            expected_lens.push(options.len());
            reqs.push(build_request(state_jcs, question, options));
        }
        let batch_req = SystemOneBatchRequest { requests: &reqs };
        let body = batch_req.to_json_string();
        let path = self.parsed.request_path("/v1/systemone/batch");
        let frame = self.post_json(&path, &body, timeout)?;
        if frame.status_code != 200 {
            let scrubbed = crate::providers::http_client::scrub_error_snippet(&frame.body, &[]);
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "/v1/systemone/batch returned HTTP {}: {scrubbed}",
                    frame.status_code
                ),
            ));
        }
        let decoded = SystemOneBatchResponse::parse(&frame.body, &expected_lens)?;
        Ok(decoded.results.into_iter().map(|r| r.logits).collect())
    }

    fn post_json(
        &self,
        path: &str,
        json_body: &str,
        timeout: Duration,
    ) -> GapResult<HttpResponseFrame> {
        // Note: `gap_net::HttpClient` only exposes total wall-clock `with_timeout` (no separate
        // `with_connect_timeout`); honor `connect_timeout` as fallback if caller passes zero timeout.
        let effective_total = if timeout.is_zero() {
            self.config.connect_timeout.max(Duration::from_millis(1))
        } else {
            timeout.max(Duration::from_millis(1))
        };
        let mut pinned = resolve_and_validate(&self.parsed, self.config.egress_guard.as_ref())?;
        pinned.path_and_query = path.to_owned();

        let target_url = format!("http://{}{path}", pinned.host_header);
        let req = NetHttpRequest::post(target_url, json_body.as_bytes().to_vec())
            .with_header(
                CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            )
            .with_header(ACCEPT, http::HeaderValue::from_static("application/json"))
            .with_timeout(effective_total)
            .with_max_response_bytes(self.config.max_response_bytes)
            .with_max_redirects(0);

        let client = HttpClient::new(EgressPolicy::default())
            .with_timeout(effective_total)
            .with_max_response_bytes(self.config.max_response_bytes)
            .with_max_redirects(0);
        let resp = client
            .send_pinned_blocking(&pinned, req)
            .map_err(|err| match err {
                GapNetError::BodyTooLarge { max_bytes } => GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("sidecar response_too_large: body exceeds {max_bytes} bytes"),
                ),
                other => GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    crate::providers::http_client::scrub_error_snippet(
                        &format!("sidecar HTTP request failed: {other}"),
                        &[],
                    ),
                ),
            })?;

        let body = String::from_utf8(resp.body.to_vec()).map_err(|_| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                "sidecar HTTP response body is not valid UTF-8",
            )
        })?;
        Ok(HttpResponseFrame {
            status_code: resp.status.as_u16(),
            body,
        })
    }
}

impl DecisionBackend for HttpSidecar {
    fn model_id(&self) -> &str {
        &self.config.model_id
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
            this.score_choice_sync(&state_owned, &question_owned, &options_owned, timeout)
        })
    }
}

impl MultiHeadDecisionBackend for HttpSidecar {
    fn model_id(&self) -> &str {
        &self.config.model_id
    }

    fn evaluate_batch(
        &self,
        state_jcs: &str,
        questions: &BTreeMap<String, DecisionQuestion>,
        timeout: Duration,
    ) -> GapResult<DecisionBatchResponse> {
        let clean_questions = crate::providers::http_client::sanitize_decision_questions(questions);
        let mut answers = BTreeMap::new();
        for (key, question) in &clean_questions {
            match question {
                DecisionQuestion::Choice {
                    instructions,
                    criteria,
                } => {
                    if criteria.len() < 2 {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("CHOICE question `{key}` requires at least 2 criteria"),
                        ));
                    }
                    let opts: Vec<GroupOption> = criteria
                        .iter()
                        .map(|(k, desc)| GroupOption {
                            key: k.clone(),
                            text: desc.clone(),
                            prior: 0.0,
                        })
                        .collect();
                    let logits = self.score_choice_sync(state_jcs, instructions, &opts, timeout)?;
                    answers.insert(key.clone(), choice_answer_from_logits(criteria, &logits));
                }
                DecisionQuestion::Score {
                    instructions,
                    criteria,
                } => {
                    if criteria.len() < 2 {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("SCORE question `{key}` requires at least 2 criteria"),
                        ));
                    }
                    let opts: Vec<GroupOption> = criteria
                        .iter()
                        .enumerate()
                        .map(|(idx, desc)| GroupOption {
                            key: idx.to_string(),
                            text: desc.clone(),
                            prior: 0.0,
                        })
                        .collect();
                    let logits = self.score_choice_sync(state_jcs, instructions, &opts, timeout)?;
                    answers.insert(key.clone(), score_answer_from_logits(criteria, &logits));
                }
                DecisionQuestion::Noul { instructions } => {
                    let (prompt, opts) = noul_prompt_and_options(instructions, None);
                    let logits = self.score_choice_sync(state_jcs, &prompt, &opts, timeout)?;
                    answers.insert(key.clone(), noul_answer_from_logits(&logits));
                }
                DecisionQuestion::NoulWithCriteria {
                    instructions,
                    true_criteria,
                    false_criteria,
                } => {
                    let (prompt, opts) = noul_prompt_and_options(
                        instructions,
                        Some((true_criteria, false_criteria)),
                    );
                    let logits = self.score_choice_sync(state_jcs, &prompt, &opts, timeout)?;
                    answers.insert(key.clone(), noul_answer_from_logits(&logits));
                }
            }
        }
        Ok(DecisionBatchResponse {
            model: self.config.model_id.clone(),
            answers,
            input_tokens: 0,
            output_tokens: 0,
            answer_meta: BTreeMap::new(),
            routing_model: None,
            truncated: false,
            state_tokens_dropped: 0,
        })
    }
}

fn build_request(state_jcs: &str, question: &str, options: &[GroupOption]) -> SystemOneRequest {
    let clean_opts = options
        .iter()
        .map(|opt| {
            let text = if opt.key == SINK_OPTION_KEY {
                SINK_OPTION_TEXT.to_owned()
            } else {
                sanitize_default(&opt.text)
            };
            GroupOption {
                key: opt.key.clone(),
                text,
                prior: opt.prior,
            }
        })
        .collect();
    SystemOneRequest {
        head: "choice".to_owned(),
        state_jcs: sanitize_default(state_jcs),
        question: sanitize_default(question),
        options: clean_opts,
        temperature: 1.0,
    }
}
