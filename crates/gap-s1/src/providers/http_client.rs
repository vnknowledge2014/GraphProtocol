//! Shared `gap-net`-backed SSRF-guarded HTTP transport abstraction for System-1 decision providers
//! (`ADR-028`, `ADR-033`, `RTE-049`, `INV-15`).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::traits::BoxFuture;
use gap_net::tls::TlsClientConfig;
use gap_net::{GapNetError, HttpClient, HttpRequest as NetHttpRequest};
use gap_route::GroupOption;
use gap_route::{SINK_OPTION_KEY, SINK_OPTION_TEXT, sanitize_default};
use gap_sec::egress::{EgressPolicy, Scheme};
use gap_sec::vault::{Redactor, SecretString};
use http::header::{ACCEPT, CONTENT_TYPE};

const MAX_ERROR_SNIPPET_CHARS: usize = 256;
const MAX_BLOCKING_HTTP_REQUESTS: usize = 64;

static BLOCKING_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

struct BlockingPermitGuard;

impl BlockingPermitGuard {
    fn try_acquire() -> GapResult<Self> {
        let mut current = BLOCKING_IN_FLIGHT.load(Ordering::Relaxed);
        loop {
            if current >= MAX_BLOCKING_HTTP_REQUESTS {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "S1 HTTP blocking offload pool saturated",
                ));
            }
            match BLOCKING_IN_FLIGHT.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for BlockingPermitGuard {
    fn drop(&mut self) {
        BLOCKING_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

struct OneshotState<T> {
    value: Option<GapResult<T>>,
    waker: Option<Waker>,
}

struct BlockingTaskFuture<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

impl<T> Future for BlockingTaskFuture<T> {
    type Output = GapResult<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(val) = guard.value.take() {
            return Poll::Ready(val);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Offloads blocking DNS resolution and `gap-net` synchronous HTTP calls onto a bounded OS
/// thread so Tokio async worker threads are never stalled (`INV-02`, `RTE-044`).
pub(crate) fn spawn_bounded_blocking<T, F>(work: F) -> BoxFuture<'static, GapResult<T>>
where
    T: Send + 'static,
    F: FnOnce() -> GapResult<T> + Send + 'static,
{
    let permit = match BlockingPermitGuard::try_acquire() {
        Ok(p) => p,
        Err(err) => return Box::pin(async move { Err(err) }),
    };
    let state: Arc<Mutex<OneshotState<T>>> = Arc::new(Mutex::new(OneshotState {
        value: None,
        waker: None,
    }));
    let worker_state = Arc::clone(&state);
    let spawned = std::thread::Builder::new()
        .name("gap-s1-http".to_owned())
        .spawn(move || {
            let _permit = permit;
            let result = work();
            let waker = {
                let mut guard = match worker_state.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard.value = Some(result);
                guard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        });
    if let Err(err) = spawned {
        return Box::pin(async move {
            Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("failed to spawn S1 HTTP offload thread: {err}"),
            ))
        });
    }
    Box::pin(BlockingTaskFuture { state })
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "x-goog-api-key" | "x-api-key" | "api-key"
    ) || lower.contains("auth")
        || lower.contains("key")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("cookie")
}

/// Builds a [`Redactor`] seeded with every sensitive outbound header value (and stripped
/// `"Bearer "` token) so provider error messages can never echo credentials (`SEC-041`, `INV-15`).
pub(crate) fn build_redactor_for_headers(headers: &[(&str, &str)]) -> Redactor {
    let redactor = Redactor::new();
    for &(name, value) in headers {
        if !is_sensitive_header_name(name) {
            continue;
        }
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            redactor.register_secret(&SecretString::new(trimmed.to_owned()));
            if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                let bare = trimmed[7..].trim();
                if !bare.is_empty() {
                    redactor.register_secret(&SecretString::new(bare.to_owned()));
                }
            }
        }
    }
    redactor
}

fn cap_chars(input: &str, max_chars: usize) -> &str {
    match input.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &input[..byte_idx],
        None => input,
    }
}

/// Caps `raw` to `<= 256` Unicode scalar values before scrubbing with [`Redactor`] (`INV-15`).
pub(crate) fn scrub_error_snippet(raw: &str, headers: &[(&str, &str)]) -> String {
    let bounded = cap_chars(raw, MAX_ERROR_SNIPPET_CHARS);
    let scrubbed = build_redactor_for_headers(headers).redact_error_message(bounded);
    cap_chars(&scrubbed, MAX_ERROR_SNIPPET_CHARS).to_owned()
}

/// Sanitizes every untrusted string field inside a `DecisionQuestion` map (`RTE-020`, `INV-15`).
#[must_use]
pub(crate) fn sanitize_decision_questions(
    questions: &BTreeMap<String, DecisionQuestion>,
) -> BTreeMap<String, DecisionQuestion> {
    questions
        .iter()
        .map(|(k, q)| {
            let clean_q = match q {
                DecisionQuestion::Choice {
                    instructions,
                    criteria,
                } => DecisionQuestion::Choice {
                    instructions: sanitize_default(instructions),
                    criteria: criteria
                        .iter()
                        .map(|(ck, desc)| {
                            let clean_desc = if ck == SINK_OPTION_KEY {
                                SINK_OPTION_TEXT.to_owned()
                            } else {
                                sanitize_default(desc)
                            };
                            (ck.clone(), clean_desc)
                        })
                        .collect(),
                },
                DecisionQuestion::Score {
                    instructions,
                    criteria,
                } => DecisionQuestion::Score {
                    instructions: sanitize_default(instructions),
                    criteria: criteria.iter().map(|c| sanitize_default(c)).collect(),
                },
                DecisionQuestion::Noul { instructions } => DecisionQuestion::Noul {
                    instructions: sanitize_default(instructions),
                },
                DecisionQuestion::NoulWithCriteria {
                    instructions,
                    true_criteria,
                    false_criteria,
                } => DecisionQuestion::NoulWithCriteria {
                    instructions: sanitize_default(instructions),
                    true_criteria: sanitize_default(true_criteria),
                    false_criteria: sanitize_default(false_criteria),
                },
            };
            (k.clone(), clean_q)
        })
        .collect()
}

use crate::candle::json::{JsonValue, escape_json_str, parse_json};
use crate::providers::types::{
    AnswerCalibratedMeta, DecisionAnswer, DecisionBatchResponse, DecisionQuestion,
};
use crate::sidecar::egress::{
    EgressGuardHook, GapSecEgressHook, ParsedEndpoint, resolve_and_validate,
};

/// Decoded HTTP response frame returned by [`DecisionHttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionHttpResponse {
    /// HTTP status code (e.g. `200`).
    pub status_code: u16,
    /// Decoded UTF-8 response body.
    pub body: String,
}

/// Pluggable HTTP/HTTPS client transport used by remote System-1 adapters (`Jev`, `Laya`, `Gemini`).
///
/// Header slices may carry credentials such as `Authorization` or `x-goog-api-key`;
/// implementations MUST NOT log or echo header values in errors (`INV-15`).
pub trait DecisionHttpTransport: Send + Sync + fmt::Debug {
    /// Dispatches a `POST` request with `application/json` body and returns the decoded response.
    fn post_json(
        &self,
        url: &str,
        extra_headers: &[(&str, &str)],
        json_body: &str,
        timeout: Duration,
    ) -> GapResult<DecisionHttpResponse>;

    /// Returns a cloned transport configured with `tls` when backed by a TLS-capable transport.
    fn with_tls_config(
        &self,
        _tls: Option<TlsClientConfig>,
    ) -> Option<Arc<dyn DecisionHttpTransport>> {
        None
    }
}

pub(crate) fn apply_optional_tls(
    transport: &mut Arc<dyn DecisionHttpTransport>,
    tls: Option<TlsClientConfig>,
) {
    if let Some(updated) = transport.with_tls_config(tls) {
        *transport = updated;
    }
}

/// Pure-std synchronous HTTP/HTTPS transport enforcing [`EgressGuardHook`] SSRF validation (`RTE-049`).
#[derive(Debug, Clone)]
pub struct TcpHttpDecisionTransport {
    /// TCP connect timeout budget.
    pub connect_timeout: Duration,
    /// Maximum allowed response payload in bytes.
    pub max_response_bytes: usize,
    /// Fail-closed egress policy invoked prior to socket connection (`INV-07` / SSRF defense).
    pub egress_guard: Arc<dyn EgressGuardHook>,
    /// Optional TLS trust configuration required for `https://` endpoints (`RTE-049`).
    pub tls: Option<TlsClientConfig>,
}

impl TcpHttpDecisionTransport {
    /// Builds a strict transport blocking loopback/RFC1918/metadata IPs.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            connect_timeout: crate::sidecar::DEFAULT_SIDECAR_CONNECT_TIMEOUT,
            max_response_bytes: crate::sidecar::DEFAULT_MAX_RESPONSE_BYTES,
            egress_guard: GapSecEgressHook::strict().into_hook(),
            tls: None,
        }
    }

    /// Builds a loopback-permitted transport for local sidecars and offline integration tests.
    #[must_use]
    pub fn loopback() -> Self {
        Self {
            egress_guard: GapSecEgressHook::loopback_allowed().into_hook(),
            ..Self::strict()
        }
    }

    /// Configures TLS trust roots (and optional mTLS client identity) for `https://` endpoints (`RTE-049`).
    #[must_use]
    pub fn with_tls(self, tls: TlsClientConfig) -> Self {
        self.with_optional_tls(Some(tls))
    }

    /// Configures an optional [`TlsClientConfig`] (`None` fails closed on `https://`, `RTE-049`).
    #[must_use]
    pub fn with_optional_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }
}

impl DecisionHttpTransport for TcpHttpDecisionTransport {
    fn post_json(
        &self,
        url: &str,
        extra_headers: &[(&str, &str)],
        json_body: &str,
        timeout: Duration,
    ) -> GapResult<DecisionHttpResponse> {
        let trimmed = url.trim();
        let parsed = ParsedEndpoint::parse_http_or_https(trimmed)?;
        if parsed.scheme == Scheme::Https && self.tls.is_none() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "https:// decision endpoint requires TLS trust configuration (TlsClientConfig)",
            ));
        }

        let raw_path = trimmed
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|idx| &rest[idx..]))
            .filter(|p| !p.is_empty())
            .unwrap_or("/");
        // Note: `gap_net::HttpClient` only exposes a total wall-clock `with_timeout` (no separate
        // `with_connect_timeout`); honor `connect_timeout` as fallback if caller passes zero timeout.
        let effective_total = if timeout.is_zero() {
            self.connect_timeout.max(Duration::from_millis(1))
        } else {
            timeout.max(Duration::from_millis(1))
        };
        let mut pinned = resolve_and_validate(&parsed, self.egress_guard.as_ref())?;
        pinned.path_and_query = raw_path.to_owned();

        let scheme_str = parsed.scheme.as_str();
        let target_url = format!("{scheme_str}://{}{raw_path}", pinned.host_header);
        let mut req = NetHttpRequest::post(target_url, json_body.as_bytes().to_vec())
            .with_header(
                CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            )
            .with_header(ACCEPT, http::HeaderValue::from_static("application/json"))
            .with_timeout(effective_total)
            .with_max_response_bytes(self.max_response_bytes)
            .with_max_redirects(0);
        for (name, val) in extra_headers {
            // Reject CR/LF header injection (`INV-15`).
            if name.contains(['\r', '\n']) || val.contains(['\r', '\n']) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("header `{name}` contains forbidden newline control characters"),
                ));
            }
            req = req.with_header_str(name, val).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("header `{name}` contains invalid HTTP header syntax"),
                )
            })?;
        }

        let mut client = HttpClient::new(EgressPolicy::default())
            .with_timeout(effective_total)
            .with_max_response_bytes(self.max_response_bytes)
            .with_max_redirects(0);
        if let Some(tls) = self.tls.as_ref() {
            client = client.with_tls(tls.clone());
        }
        let resp = client
            .send_pinned_blocking(&pinned, req)
            .map_err(|err| match err {
                GapNetError::BodyTooLarge { max_bytes } => GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("decision provider response_too_large: exceeds {max_bytes} bytes"),
                ),
                other => GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    scrub_error_snippet(
                        &format!("decision provider HTTP request failed: {other}"),
                        extra_headers,
                    ),
                ),
            })?;

        let body = String::from_utf8(resp.body.to_vec()).map_err(|_| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                "decision provider HTTP response body is not valid UTF-8",
            )
        })?;
        Ok(DecisionHttpResponse {
            status_code: resp.status.as_u16(),
            body,
        })
    }

    fn with_tls_config(
        &self,
        tls: Option<TlsClientConfig>,
    ) -> Option<Arc<dyn DecisionHttpTransport>> {
        Some(Arc::new(self.clone().with_optional_tls(tls)))
    }
}

/// Builds a sanitized single-route `choice` question map compatible with Laya, Jev, and Gemini Decision 1.
#[must_use]
pub(crate) fn build_routing_questions(
    question: &str,
    options: &[GroupOption],
) -> BTreeMap<String, DecisionQuestion> {
    let clean_question = sanitize_default(question);
    let mut criteria = Vec::with_capacity(options.len());
    for opt in options {
        let text = if opt.key == SINK_OPTION_KEY {
            SINK_OPTION_TEXT.to_owned()
        } else {
            sanitize_default(&opt.text)
        };
        criteria.push((opt.key.clone(), text));
    }
    let mut map = BTreeMap::new();
    map.insert(
        "route".to_owned(),
        DecisionQuestion::Choice {
            instructions: clean_question,
            criteria,
        },
    );
    map
}

/// Writes shared JSON `{ "model": ..., "<input_field>": ..., "questions": { ... } }` request body.
#[allow(dead_code)]
pub(crate) fn encode_decision_request_json(
    model: &str,
    input_field: &str,
    state_json_or_text: &str,
    questions: &BTreeMap<String, DecisionQuestion>,
) -> String {
    encode_decision_request_json_with_controls(
        model,
        input_field,
        state_json_or_text,
        questions,
        None,
        None,
    )
}

/// Writes shared JSON request body with optional `laya-serve` body controls (`min_confidence`, `max_len`).
pub(crate) fn encode_decision_request_json_with_controls(
    model: &str,
    input_field: &str,
    state_json_or_text: &str,
    questions: &BTreeMap<String, DecisionQuestion>,
    min_confidence: Option<f64>,
    max_len: Option<usize>,
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"model\":\"");
    out.push_str(&escape_json_str(model));
    out.push_str("\",\"");
    out.push_str(&escape_json_str(input_field));
    out.push_str("\":");
    // Preserve structured JSON objects/arrays when valid; otherwise encode as sanitized JSON string.
    let trimmed = state_json_or_text.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('[')) && parse_json(trimmed).is_ok() {
        out.push_str(trimmed);
    } else {
        out.push('"');
        out.push_str(&escape_json_str(state_json_or_text));
        out.push('"');
    }
    out.push_str(",\"questions\":{");
    for (q_idx, (qid, q)) in questions.iter().enumerate() {
        if q_idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&escape_json_str(qid));
        out.push_str("\":");
        match q {
            DecisionQuestion::Choice {
                instructions,
                criteria,
            } => {
                out.push_str("{\"type\":\"choice\",\"instructions\":\"");
                out.push_str(&escape_json_str(instructions));
                out.push_str("\",\"criteria\":{");
                for (c_idx, (k, desc)) in criteria.iter().enumerate() {
                    if c_idx > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    out.push_str(&escape_json_str(k));
                    out.push_str("\":\"");
                    out.push_str(&escape_json_str(desc));
                    out.push('"');
                }
                out.push_str("}}");
            }
            DecisionQuestion::Score {
                instructions,
                criteria,
            } => {
                out.push_str("{\"type\":\"score\",\"instructions\":\"");
                out.push_str(&escape_json_str(instructions));
                out.push_str("\",\"criteria\":[");
                for (c_idx, label) in criteria.iter().enumerate() {
                    if c_idx > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    out.push_str(&escape_json_str(label));
                    out.push('"');
                }
                out.push_str("]}");
            }
            DecisionQuestion::Noul { instructions } => {
                out.push_str("{\"type\":\"noul\",\"instructions\":\"");
                out.push_str(&escape_json_str(instructions));
                out.push_str("\"}");
            }
            DecisionQuestion::NoulWithCriteria {
                instructions,
                true_criteria,
                false_criteria,
            } => {
                out.push_str("{\"type\":\"noul\",\"instructions\":\"");
                out.push_str(&escape_json_str(instructions));
                out.push_str("\",\"criteria\":{\"true\":\"");
                out.push_str(&escape_json_str(true_criteria));
                out.push_str("\",\"false\":\"");
                out.push_str(&escape_json_str(false_criteria));
                out.push_str("\"}}");
            }
        }
    }
    out.push('}');
    if let Some(mc) = min_confidence
        && mc.is_finite()
    {
        out.push_str(",\"min_confidence\":");
        out.push_str(&mc.to_string());
    }
    if let Some(ml) = max_len {
        out.push_str(",\"max_len\":");
        out.push_str(&ml.to_string());
    }
    out.push('}');
    out
}

/// Parses provider answers object (shared across `Jev`, `@receptron/laya`, and `gemini-decision-1`).
pub(crate) fn parse_answers_map(
    answers_val: &JsonValue,
) -> GapResult<BTreeMap<String, DecisionAnswer>> {
    let obj = answers_val.as_object().ok_or_else(|| {
        GapError::new(
            ErrorCode::DiscoveryDegraded,
            "decision provider response `answers` must be a JSON object",
        )
    })?;
    let mut parsed = BTreeMap::new();
    for (qid, ans_val) in obj {
        parsed.insert(qid.clone(), parse_single_answer(qid, ans_val)?);
    }
    Ok(parsed)
}

fn parse_single_answer(qid: &str, val: &JsonValue) -> GapResult<DecisionAnswer> {
    let kind = val
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| {
            if val.get("noul").is_some() {
                "noul"
            } else if val.get("score").is_some() {
                "score"
            } else {
                "choice"
            }
        });

    let confidence_opt = match val
        .get("answer_confidence")
        .or_else(|| val.get("confidence"))
        .and_then(JsonValue::as_f64)
    {
        Some(raw) => {
            let narrowed = raw as f32;
            if !narrowed.is_finite() || !(0.0_f32..=1.0_f32).contains(&narrowed) {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("decision answer `{qid}` confidence is non-finite or out of [0, 1]"),
                ));
            }
            Some(narrowed)
        }
        None => None,
    };

    match kind {
        "choice" => {
            let choice = val
                .get("choice")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::DiscoveryDegraded,
                        format!("choice answer `{qid}` missing non-empty `choice`"),
                    )
                })?
                .to_owned();
            let probs = parse_prob_object(qid, val.get("probabilities"))?;
            let max_p = probs.iter().map(|(_, p)| *p).fold(0.0_f32, f32::max);
            Ok(DecisionAnswer::Choice {
                choice,
                probabilities: probs,
                confidence: confidence_opt.unwrap_or(max_p),
            })
        }
        "score" => {
            let score = val
                .get("score")
                .and_then(JsonValue::as_f64)
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::DiscoveryDegraded,
                        format!("score answer `{qid}` missing numeric `score`"),
                    )
                })? as f32;
            if !score.is_finite() {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("score answer `{qid}` score is non-finite after f32 narrowing"),
                ));
            }
            let probs = match val.get("probabilities") {
                Some(p) => parse_prob_object(qid, Some(p))?,
                None => Vec::new(),
            };
            let mut legend = Vec::new();
            match val.get("legend") {
                Some(JsonValue::Object(leg_obj)) => {
                    for (k, v) in leg_obj {
                        if let Some(s) = v.as_str() {
                            legend.push((k.clone(), s.to_owned()));
                        }
                    }
                }
                Some(JsonValue::String(s)) => {
                    // Providers such as Jev 1.16 LTSafe / Gemini Decision 2 may return `legend`
                    // as a single selected-level summary string; store under key `"selected"`.
                    legend.push((String::from("selected"), s.to_owned()));
                }
                _ => {}
            }
            let max_p = probs.iter().map(|(_, p)| *p).fold(0.0_f32, f32::max);
            Ok(DecisionAnswer::Score {
                score,
                legend,
                probabilities: probs,
                confidence: confidence_opt.unwrap_or(max_p),
            })
        }
        "noul" => {
            let noul = val.get("noul").and_then(JsonValue::as_f64).ok_or_else(|| {
                GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("noul answer `{qid}` missing numeric `noul` probability"),
                )
            })? as f32;
            if !noul.is_finite() {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("noul answer `{qid}` probability is non-finite after f32 narrowing"),
                ));
            }
            let clamped = noul.clamp(0.0_f32, 1.0_f32);
            Ok(DecisionAnswer::Noul {
                noul: clamped,
                confidence: confidence_opt.unwrap_or_else(|| clamped.max(1.0_f32 - clamped)),
            })
        }
        other => Err(GapError::new(
            ErrorCode::DiscoveryDegraded,
            format!("unsupported decision answer type `{other}` for `{qid}`"),
        )),
    }
}

fn parse_prob_object(qid: &str, raw: Option<&JsonValue>) -> GapResult<Vec<(String, f32)>> {
    let map = raw.and_then(JsonValue::as_object).ok_or_else(|| {
        GapError::new(
            ErrorCode::DiscoveryDegraded,
            format!("decision answer `{qid}` missing `probabilities` object"),
        )
    })?;
    if map.is_empty() {
        return Err(GapError::new(
            ErrorCode::DiscoveryDegraded,
            format!("decision answer `{qid}` returned empty `probabilities` object"),
        ));
    }
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        let p = v.as_f64().ok_or_else(|| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("decision probability `{qid}.{k}` is not a finite number"),
            )
        })? as f32;
        if !p.is_finite() || !(0.0_f32..=1.0_f32).contains(&p) {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("decision probability `{qid}.{k}` must be finite and within [0.0, 1.0]"),
            ));
        }
        out.push((k.clone(), p));
    }
    Ok(out)
}

/// Resolves a configured base or full endpoint URL so it ends cleanly with `expected_suffix`.
#[must_use]
pub(crate) fn resolve_provider_url(endpoint: &str, expected_suffix: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.ends_with(expected_suffix) {
        trimmed.to_owned()
    } else {
        format!("{trimmed}{expected_suffix}")
    }
}

/// Parameters for executing a shared batch decision request (`ADR-028`).
pub(crate) struct DecisionBatchParams<'a> {
    pub(crate) post_url: &'a str,
    pub(crate) headers: &'a [(&'a str, &'a str)],
    pub(crate) model: &'a str,
    pub(crate) input_field: &'a str,
    pub(crate) state_json_or_text: &'a str,
    pub(crate) questions: &'a BTreeMap<String, DecisionQuestion>,
    pub(crate) min_confidence: Option<f64>,
    pub(crate) max_len: Option<usize>,
    pub(crate) timeout: Duration,
    pub(crate) provider_label: &'a str,
}

/// Shared batch decision execution across Laya, Jev, and Gemini Decision providers (`ADR-028`).
pub(crate) fn dispatch_decision_batch(
    transport: &dyn DecisionHttpTransport,
    params: &DecisionBatchParams<'_>,
) -> GapResult<DecisionBatchResponse> {
    if params.questions.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "{}: `questions` map must be non-empty",
                params.provider_label
            ),
        ));
    }
    let clean_questions = sanitize_decision_questions(params.questions);
    let body = encode_decision_request_json_with_controls(
        params.model,
        params.input_field,
        params.state_json_or_text,
        &clean_questions,
        params.min_confidence,
        params.max_len,
    );
    let resp = transport.post_json(params.post_url, params.headers, &body, params.timeout)?;
    if !(200..300).contains(&resp.status_code) {
        // Never include outbound auth headers or echoed secrets in errors (`SEC-041`, `INV-15`).
        let scrubbed = scrub_error_snippet(&resp.body, params.headers);
        return Err(GapError::new(
            ErrorCode::DiscoveryDegraded,
            format!(
                "{} returned HTTP {}: {scrubbed}",
                params.provider_label, resp.status_code
            ),
        ));
    }
    let val = parse_json(&resp.body).map_err(|err| {
        let scrubbed = scrub_error_snippet(
            &format!("invalid {} response JSON: {err}", params.provider_label),
            params.headers,
        );
        GapError::new(ErrorCode::DiscoveryDegraded, scrubbed)
    })?;
    let answers_val = val
        .get("answers")
        .or_else(|| val.get("decisions"))
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "{} response missing `answers` object",
                    params.provider_label
                ),
            )
        })?;
    let answers = parse_answers_map(answers_val)?;
    let answer_meta = parse_answer_meta_map(answers_val);
    let echoed_model = val
        .get("model")
        .or_else(|| val.get("model_id"))
        .and_then(JsonValue::as_str)
        .unwrap_or(params.model)
        .to_owned();
    let routing_model = val
        .get("routing")
        .and_then(|r| r.get("model"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let usage = val.get("usage");
    let input_tokens = extract_usage_tokens(
        usage,
        &[
            "input_tokens",
            "inputTokens",
            "total_input_tokens",
            "totalInputTokens",
        ],
    );
    let output_tokens = extract_usage_tokens(
        usage,
        &[
            "output_tokens",
            "outputTokens",
            "total_output_tokens",
            "totalOutputTokens",
        ],
    );
    let truncated = usage
        .and_then(|u| u.get("truncated"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let state_tokens_dropped =
        extract_usage_tokens(usage, &["state_tokens_dropped", "stateTokensDropped"]);

    Ok(DecisionBatchResponse {
        model: echoed_model,
        answers,
        input_tokens,
        output_tokens,
        answer_meta,
        routing_model,
        truncated,
        state_tokens_dropped,
    })
}

fn parse_answer_meta_map(answers_val: &JsonValue) -> BTreeMap<String, AnswerCalibratedMeta> {
    let mut out = BTreeMap::new();
    let Some(obj) = answers_val.as_object() else {
        return out;
    };
    for (qid, ans_val) in obj {
        let prediction_set: Vec<String> = ans_val
            .get("prediction_set")
            .and_then(JsonValue::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let abstain = ans_val.get("abstain").and_then(JsonValue::as_bool);
        let unbound = ans_val.get("unbound").and_then(JsonValue::as_bool);
        let route = ans_val
            .get("route")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let route_reason = ans_val
            .get("route_reason")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let low_confidence = ans_val.get("low_confidence").and_then(JsonValue::as_bool);
        let abstention = ans_val
            .get("abstention")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let abstention_threshold = ans_val
            .get("abstention_threshold")
            .and_then(JsonValue::as_f64)
            .map(|v| v as f32)
            .filter(|v| v.is_finite() && (0.0_f32..=1.0_f32).contains(v));

        if !prediction_set.is_empty()
            || abstain.is_some()
            || unbound.is_some()
            || route.is_some()
            || route_reason.is_some()
            || low_confidence.is_some()
            || abstention.is_some()
            || abstention_threshold.is_some()
        {
            out.insert(
                qid.clone(),
                AnswerCalibratedMeta {
                    prediction_set,
                    abstain,
                    unbound,
                    route,
                    route_reason,
                    low_confidence,
                    abstention,
                    abstention_threshold,
                },
            );
        }
    }
    out
}

fn extract_usage_tokens(usage: Option<&JsonValue>, keys: &[&str]) -> u64 {
    usage
        .and_then(|u| keys.iter().find_map(|k| u.get(k)))
        .and_then(JsonValue::as_usize)
        .unwrap_or(0) as u64
}
