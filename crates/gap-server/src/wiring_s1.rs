//! Optional System-1 (`Laya`) discovery backend wiring and graceful `BaselineRouter` fallback
//! (`spec/04-routing.md` §6, `RTE-041`, `RTE-042`, `RTE-044`, `RTE-045`, `INV-17`, `WP-M5-03`).

#[allow(unused_imports)]
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::Duration;

#[allow(unused_imports)]
use gap_core::config::{Profile, RouterProviderConfig};
#[allow(unused_imports)]
use gap_core::context::RequestContext;
#[allow(unused_imports)]
use gap_core::decision::{
    DecideBatchRequest, DecisionAnswerView, DecisionBatchView, DecisionEvaluationService,
    DecisionProbabilityView, DecisionQuestionKind, DecisionStatus, DisabledDecisionService,
};
#[allow(unused_imports)]
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::secret::SecretString;
use gap_core::traits::{BoxFuture, DiscoveryService, Embedder};
use gap_route::s1_adapter::{
    BaselineRouter, DecisionBackend, RoutingModel, S1AdapterConfig, S1RouterAdapter,
};
use gap_route::{DiscoveryConfig, GroupOption, RouteDiscoveryService, VisibilityFactory};
#[cfg(feature = "s1")]
pub use gap_s1::Precision;
#[cfg(feature = "s1")]
use gap_s1::sidecar::{HttpSidecar, SidecarConfig};
#[cfg(feature = "s1")]
use gap_s1::{
    DecisionAnswer, DecisionQuestion, GEMINI_DECISION_1_DEFAULT_MODEL,
    GEMINI_DECISION_2_DEFAULT_MODEL, GeminiDecisionBackend, GeminiDecisionConfig,
    JEV_DEFAULT_MODEL, JEV_LTS_DEFAULT_MODEL, JevBackend, JevConfig, LAYA_SERVE_DEFAULT_MODEL,
    LayaCandle, LayaServeBackend, LayaServeConfig, LayaTokenizer, MultiHeadDecisionBackend,
    RECEPTON_LAYA_DEFAULT_MODEL, ReceptronLayaBackend, ReceptronLayaConfig,
};
#[cfg(not(feature = "s1"))]
/// Quantization precision selector for System-1 weights (`RTE-044`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    /// 32-bit IEEE 754 floating point.
    F32,
    /// 16-bit IEEE 754 half precision.
    F16,
}

#[allow(unused_imports)]
use crate::assemble::{BranchBuildError, ServerFile};

/// Configuration selecting which System-1 (`Laya`) backend `gap-server` wires into discovery
/// (`RTE-041`, `RTE-044`, `INV-17`).
#[derive(Debug, Clone, Default)]
pub enum S1BackendMode {
    /// Disable System-1 inference and route directly via [`BaselineRouter`] (`INV-17`).
    #[default]
    Disabled,
    /// Calibrated built-in [`LayaCandle`] checkpoint in `precision` (no disk I/O).
    CalibratedInMemory {
        /// Tensor storage precision (`F32` or `F16`).
        precision: Precision,
    },
    /// ONNX Runtime System-1 backend (`router.provider = "laya_ort"`, degrades fail-open if
    /// external ONNX checkpoint or runtime feature is absent, `INV-17`).
    LayaOrt {
        /// Optional configured model path or identifier.
        model: Option<String>,
    },
    /// Memory-map an external `.safetensors` checkpoint from `weights_path` (`ARC-003`).
    ///
    /// If loading or validating the weights or tokenizer fails at startup, [`wire_s1_discovery`]
    /// logs a structured warning and falls back to [`BaselineRouter`] without aborting startup
    /// (`RTE-044`, `INV-17`).
    Safetensors {
        /// Path to the verified `.safetensors` weights file.
        weights_path: PathBuf,
        /// Optional HuggingFace `vocab.json` tokenizer path (`None` selects `LayaTokenizer::builtin_default`).
        vocab_path: Option<PathBuf>,
        /// Expected tensor precision stored in the checkpoint (`F32` or `F16`).
        precision: Precision,
    },
    /// Generic `/v1/systemone` HTTP sidecar (`omni decide --endpoint`).
    HttpSidecar {
        /// Base URL of the `/v1/systemone` endpoint.
        endpoint: String,
        /// Permit loopback destinations when true (`dev` / local tests).
        allow_loopback: bool,
    },
    /// `@receptron/laya` ONNX HTTP bridge (`github.com/receptron/laya`).
    ReceptronLaya {
        /// Base URL of the `@receptron/laya` endpoint.
        endpoint: String,
        /// Optional model override (`convaiinnovations/laya` default).
        model: Option<String>,
        /// Permit loopback destinations when true.
        allow_loopback: bool,
    },
    /// Official `NandhaKishorM/laya` `0.6.0` / `Vega-U` HTTP server (`POST /v1/systemone`).
    LayaServe {
        /// Base URL of `laya-serve` endpoint or local TLS proxy.
        endpoint: String,
        /// Optional model override (`convaiinnovations/laya` default; supports `vega`, `multilingual`, etc.).
        model: Option<String>,
        /// Optional redacted bearer API credential (`LAYA_API_KEY`, `INV-15`).
        api_key: Option<SecretString>,
        /// Permit loopback destinations when true.
        allow_loopback: bool,
        /// Optional provider-side conformal abstention threshold in `[0.0, 1.0]`.
        min_confidence: Option<f64>,
        /// Optional provider-side token budget override (`64..=131_072`).
        max_len: Option<usize>,
    },
    /// TypeSafe AI `Jev` (`POST /v1/systemone`, `model: "jev-latest"`).
    Jev {
        /// Base URL of Jev endpoint or local TLS proxy.
        endpoint: String,
        /// Optional model override (`jev-latest` default).
        model: Option<String>,
        /// Optional redacted bearer API credential (`INV-15`).
        api_key: Option<SecretString>,
        /// Permit loopback destinations when true.
        allow_loopback: bool,
    },
    /// TypeSafe AI `Jev 1.16.0 LTSafe` (`POST /v1/systemone`, defaults to `jev-1.16.0`).
    JevLts {
        /// Base URL of Jev endpoint or local TLS proxy.
        endpoint: String,
        /// Optional model override (`jev-1.16.0` default).
        model: Option<String>,
        /// Optional redacted bearer API credential (`INV-15`).
        api_key: Option<SecretString>,
        /// Permit loopback destinations when true.
        allow_loopback: bool,
    },
    /// Google `Gemini Decision 1` (`POST /v1beta/decisions`, zero output tokens).
    GeminiDecision1 {
        /// Base URL of Gemini Decisions endpoint or local TLS proxy.
        endpoint: String,
        /// Optional model override (`gemini-decision-1` default).
        model: Option<String>,
        /// Optional redacted `x-goog-api-key` credential (`INV-15`).
        api_key: Option<SecretString>,
        /// Permit loopback destinations when true.
        allow_loopback: bool,
    },
    /// Google `Gemini Decisions` v2 (`POST /v1beta/decisions`, defaults to `gemini-decision-2`, zero output tokens, `RTE-048`).
    GeminiDecisions {
        /// Base URL of Gemini Decisions endpoint or local TLS proxy.
        endpoint: String,
        /// Optional model override (`gemini-decision-2` default).
        model: Option<String>,
        /// Optional redacted `x-goog-api-key` credential (`INV-15`).
        api_key: Option<SecretString>,
        /// Permit loopback destinations when true.
        allow_loopback: bool,
    },
}

/// Complete configuration bundle for wiring GAP's discovery service with optional System-1
/// reranking (`WP-M5-03`).
#[derive(Clone)]
pub struct S1WiringConfig {
    /// Selected System-1 backend mode (`Disabled`, `CalibratedInMemory`, or `Safetensors`).
    pub mode: S1BackendMode,
    /// Concurrency semaphore, TTL cache, debias, and circuit-breaker configuration (`RTE-043`..`046`).
    pub adapter: S1AdapterConfig,
    /// High-level discovery configuration (`top_k_groups`, `s1_timeout_ms`, calibration enforcement).
    pub discovery: DiscoveryConfig,
    /// Active gateway deployment profile (`Dev` or `Prod`).
    pub profile: Profile,
    /// Optional query embedder used during hybrid retrieval (`ADR-010`).
    pub embedder: Option<Arc<dyn Embedder>>,
    /// Optional principal-aware schema visibility policy factory (`INV-05`).
    pub visibility_factory: Option<VisibilityFactory>,
    /// Shared gateway secret redactor reused by `S1DecisionService` (`SEC-041`, `INV-15`).
    pub secret_redactor: Option<Arc<gap_sec::vault::Redactor>>,
    /// Resolved custom PEM CA certificate(s) for `https://` router endpoints (`RTE-049`, `INV-15`).
    pub tls_ca_pem: Option<Vec<u8>>,
    /// Whether to load host system root CA certificates when `tls_ca_pem` is `None` (`RTE-049`).
    pub use_system_ca_bundle: bool,
    /// Post-quantum TLS 1.3 mode for outbound decision HTTPS (`hybrid_preferred`, `hybrid_strict`, or `classical_only`, `SEC-112`, `RTE-049`).
    pub pqc_tls_mode: String,
}

impl fmt::Debug for S1WiringConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S1WiringConfig")
            .field("mode", &self.mode)
            .field("adapter", &self.adapter)
            .field("discovery", &self.discovery)
            .field("profile", &self.profile)
            .field("has_embedder", &self.embedder.is_some())
            .field("has_visibility_factory", &self.visibility_factory.is_some())
            .field("has_tls_ca_pem", &self.tls_ca_pem.is_some())
            .field("use_system_ca_bundle", &self.use_system_ca_bundle)
            .field("pqc_tls_mode", &self.pqc_tls_mode)
            .finish()
    }
}

impl Default for S1WiringConfig {
    fn default() -> Self {
        Self::from_profile(Profile::Dev)
    }
}

impl S1WiringConfig {
    /// Constructs a baseline-first configuration appropriate for `profile` (`INV-17`).
    ///
    /// Query redaction/storage in `Dev` defaults `store_queries = true` whereas `Prod` sets
    /// `store_queries = false` (`RTE-100`).
    #[must_use]
    pub fn from_profile(profile: Profile) -> Self {
        let mut discovery = DiscoveryConfig::default();
        discovery.privacy.store_queries = matches!(profile, Profile::Dev);
        Self {
            mode: S1BackendMode::Disabled,
            adapter: S1AdapterConfig::default(),
            discovery,
            profile,
            embedder: None,
            visibility_factory: None,
            secret_redactor: None,
            tls_ca_pem: None,
            use_system_ca_bundle: true,
            pqc_tls_mode: "hybrid_preferred".to_owned(),
        }
    }

    /// Derives [`S1WiringConfig`] from a validated [`ServerFile`] (`[router]` & `[embeddings]`,
    /// `RTE-049`, `RTE-007`..`RTE-009`, `ING-039`, `INV-15`).
    ///
    /// Resolves any configured `router.api_key_secret` and wires the discovery-plane
    /// [`gap_models::CachedResilientEmbedder`] from `[embeddings]` without echoing secret material
    /// in errors.
    ///
    /// # Errors
    ///
    /// Returns [`BranchBuildError`] when `router.api_key_secret` or `[embeddings]` configuration,
    /// policy, or secret resolution fails.
    pub fn from_server_file(server_file: &ServerFile) -> Result<Self, BranchBuildError> {
        let embedders = crate::embed_wiring::build_configured_embedders(server_file).map_err(
            |err| match err {
                crate::embed_wiring::EmbedWiringError::Secret(branch_err) => branch_err,
                other => match gap_core::ids::BranchId::new("embeddings") {
                    Ok(branch_id) => BranchBuildError::ConnectorInit {
                        branch_id,
                        reason: other.to_string(),
                    },
                    Err(_) => BranchBuildError::SecretResolution {
                        field_path: "embeddings".to_owned(),
                        reference: server_file.config().embeddings.model.clone(),
                        reason: other.to_string(),
                    },
                },
            },
        )?;
        Self::from_server_file_with_embedder(server_file, embedders.discovery)
    }

    /// Derives [`S1WiringConfig`] from `server_file` while attaching an already-constructed
    /// discovery-plane `embedder` (`RTE-007`..`RTE-009`, `RTE-049`, `INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`BranchBuildError::SecretResolution`] when `router.api_key_secret` fails to resolve.
    pub fn from_server_file_with_embedder(
        server_file: &ServerFile,
        embedder: Option<Arc<dyn Embedder>>,
    ) -> Result<Self, BranchBuildError> {
        let cfg = server_file.config();
        let mut out = Self::from_profile(cfg.profile);
        out.discovery.s1_timeout_ms = cfg.router.timeout_ms;
        out.embedder = embedder;
        out.secret_redactor = Some(Arc::clone(server_file.secret_redactor()));
        out.use_system_ca_bundle = cfg.router.use_system_ca_bundle;
        out.pqc_tls_mode = cfg.router.pqc_tls_mode.clone();
        out.tls_ca_pem = match &cfg.router.tls_ca_secret {
            Some(secret_ref) => {
                let ca_secret = server_file.resolve_secret(secret_ref, "router.tls_ca_secret")?;
                Some(ca_secret.expose_secret().as_bytes().to_vec())
            }
            None => None,
        };
        let allow_loopback = matches!(cfg.profile, Profile::Dev);
        let api_key = match &cfg.router.api_key_secret {
            Some(secret_ref) => {
                Some(server_file.resolve_secret(secret_ref, "router.api_key_secret")?)
            }
            None => None,
        };
        let trimmed_model = cfg
            .router
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        out.mode = match cfg.router.provider {
            RouterProviderConfig::Disabled => S1BackendMode::Disabled,
            RouterProviderConfig::LayaCandle => match trimmed_model {
                Some(raw) => {
                    let p = Path::new(raw);
                    let weights_path = if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        server_file.base_dir().join(p)
                    };
                    S1BackendMode::Safetensors {
                        weights_path,
                        vocab_path: None,
                        precision: Precision::F16,
                    }
                }
                None => S1BackendMode::CalibratedInMemory {
                    precision: Precision::F16,
                },
            },
            RouterProviderConfig::LayaOrt => S1BackendMode::LayaOrt {
                model: trimmed_model.map(ToOwned::to_owned),
            },
            RouterProviderConfig::HttpSidecar => S1BackendMode::HttpSidecar {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                allow_loopback,
            },
            RouterProviderConfig::ReceptronLaya => S1BackendMode::ReceptronLaya {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                model: trimmed_model.map(ToOwned::to_owned),
                allow_loopback,
            },
            RouterProviderConfig::LayaServe => S1BackendMode::LayaServe {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                model: trimmed_model.map(ToOwned::to_owned),
                api_key,
                allow_loopback,
                min_confidence: cfg.router.min_confidence,
                max_len: cfg.router.max_len,
            },
            RouterProviderConfig::Jev => S1BackendMode::Jev {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                model: trimmed_model.map(ToOwned::to_owned),
                api_key,
                allow_loopback,
            },
            RouterProviderConfig::JevLts => S1BackendMode::JevLts {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                model: trimmed_model.map(ToOwned::to_owned),
                api_key,
                allow_loopback,
            },
            RouterProviderConfig::GeminiDecision1 => S1BackendMode::GeminiDecision1 {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                model: trimmed_model.map(ToOwned::to_owned),
                api_key,
                allow_loopback,
            },
            RouterProviderConfig::GeminiDecisions => S1BackendMode::GeminiDecisions {
                endpoint: cfg.router.endpoint.clone().unwrap_or_default(),
                model: trimmed_model.map(ToOwned::to_owned),
                api_key,
                allow_loopback,
            },
        };
        Ok(out)
    }
}

/// Async timeout wrapper around any [`DecisionBackend`] using [`tokio::time::timeout`] (`RTE-044`).
#[derive(Debug, Clone)]
pub struct TokioTimeoutBackend<B> {
    inner: B,
}

impl<B> TokioTimeoutBackend<B> {
    /// Wraps `inner` so [`DecisionBackend::score_choice_with_timeout`] actively preempts stalls.
    #[must_use]
    pub const fn new(inner: B) -> Self {
        Self { inner }
    }

    /// Borrows the underlying [`DecisionBackend`].
    #[must_use]
    pub const fn inner(&self) -> &B {
        &self.inner
    }
}

impl<B: DecisionBackend> DecisionBackend for TokioTimeoutBackend<B> {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn head_max_len(&self) -> usize {
        self.inner.head_max_len()
    }

    fn score_choice<'a>(
        &'a self,
        state_jcs: &'a str,
        question: &'a str,
        options: &'a [GroupOption],
    ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
        self.inner.score_choice(state_jcs, question, options)
    }

    fn score_choice_with_timeout<'a>(
        &'a self,
        state_jcs: &'a str,
        question: &'a str,
        options: &'a [GroupOption],
        timeout: Duration,
    ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
        Box::pin(async move {
            tokio::time::timeout(
                timeout,
                self.inner.score_choice(state_jcs, question, options),
            )
            .await
            .map_err(|_| {
                GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("S1 inference timed out after {}ms", timeout.as_millis()),
                )
            })?
        })
    }
}

/// Non-generative System-1 decision evaluator implementing [`DecisionEvaluationService`] over any
/// [`MultiHeadDecisionBackend`] with bounded blocking offload, timeout preemption, and fail-open
/// `DEGRADED` fallback (`GQL-025`, `RTE-050`, `INV-15`, `INV-17`).
#[cfg(feature = "s1")]
#[derive(Debug, Clone)]
pub struct S1DecisionService<B> {
    backend: Arc<B>,
    router_id: String,
    timeout: Duration,
    redactor: Arc<gap_sec::vault::Redactor>,
}

#[cfg(feature = "s1")]
impl<B: MultiHeadDecisionBackend + 'static> S1DecisionService<B> {
    /// Creates an [`S1DecisionService`] wrapping `backend` with configured timeout budget.
    #[must_use]
    pub fn new(backend: Arc<B>, router_id: impl Into<String>, timeout: Duration) -> Self {
        Self {
            backend,
            router_id: router_id.into(),
            timeout: timeout.max(Duration::from_millis(1)),
            redactor: Arc::new(gap_sec::vault::Redactor::new()),
        }
    }

    /// Reuses the shared gateway [`gap_sec::vault::Redactor`] for degraded warnings (`SEC-041`, `INV-15`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<gap_sec::vault::Redactor>) -> Self {
        self.redactor = redactor;
        self
    }

    fn degraded(&self, reason: &str) -> DecisionBatchView {
        let scrubbed = self.redactor.redact_error_message(reason);
        DecisionBatchView {
            status: DecisionStatus::Degraded,
            model: self.backend.model_id().to_owned(),
            router: self.router_id.clone(),
            input_tokens: 0,
            output_tokens: 0,
            answers: Vec::new(),
            warning: Some(scrubbed),
        }
    }
}

#[cfg(feature = "s1")]
impl<B: MultiHeadDecisionBackend + 'static> DecisionEvaluationService for S1DecisionService<B> {
    fn evaluate_decisions<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        req: DecideBatchRequest,
    ) -> BoxFuture<'a, GapResult<DecisionBatchView>> {
        Box::pin(async move {
            let mut question_map = BTreeMap::new();
            for q in &req.questions {
                let wire_q = match q.kind {
                    DecisionQuestionKind::Choice => DecisionQuestion::Choice {
                        instructions: q.instructions.clone(),
                        criteria: q
                            .criteria
                            .iter()
                            .map(|c| (c.key.clone(), c.description.clone()))
                            .collect(),
                    },
                    DecisionQuestionKind::Score => DecisionQuestion::Score {
                        instructions: q.instructions.clone(),
                        criteria: q.criteria.iter().map(|c| c.description.clone()).collect(),
                    },
                    DecisionQuestionKind::Noul => {
                        if q.criteria.is_empty() {
                            DecisionQuestion::Noul {
                                instructions: q.instructions.clone(),
                            }
                        } else if q.criteria.len() == 2 {
                            let true_desc = q
                                .criteria
                                .iter()
                                .find(|c| c.key == "true")
                                .map(|c| c.description.as_str());
                            let false_desc = q
                                .criteria
                                .iter()
                                .find(|c| c.key == "false")
                                .map(|c| c.description.as_str());
                            match (true_desc, false_desc) {
                                (Some(t), Some(f)) => DecisionQuestion::noul_with_criteria(
                                    q.instructions.clone(),
                                    t,
                                    f,
                                ),
                                _ => {
                                    return Err(GapError::new(
                                        ErrorCode::ValidationError,
                                        format!(
                                            "NOUL question `{}` criteria must contain exact keys `true` and `false` (`GQL-025`, `RTE-047`)",
                                            q.key
                                        ),
                                    ));
                                }
                            }
                        } else {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "NOUL question `{}` criteria must be empty or contain exact 2 keys `true` and `false` (`GQL-025`, `RTE-047`)",
                                    q.key
                                ),
                            ));
                        }
                    }
                };
                question_map.insert(q.key.clone(), wire_q);
            }

            let backend = Arc::clone(&self.backend);
            let timeout = self.timeout;
            let state_jcs = req.state_jcs.clone();
            let eval_fut = tokio::task::spawn_blocking(move || {
                backend.evaluate_batch(&state_jcs, &question_map, timeout)
            });

            let batch = match tokio::time::timeout(timeout, eval_fut).await {
                Ok(Ok(Ok(batch))) => batch,
                Ok(Ok(Err(err))) => return Ok(self.degraded(err.message())),
                Ok(Err(join_err)) => {
                    return Ok(self.degraded(&format!("S1 decision worker failed: {join_err}")));
                }
                Err(_) => {
                    return Ok(self.degraded(&format!(
                        "S1 decision evaluation timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
            };

            let mut answers = Vec::with_capacity(req.questions.len());
            for q in &req.questions {
                let Some(ans) = batch.answers.get(&q.key) else {
                    return Ok(self.degraded(&format!(
                        "S1 backend omitted answer for question key `{}`",
                        q.key
                    )));
                };
                match (q.kind, ans) {
                    (
                        DecisionQuestionKind::Choice,
                        DecisionAnswer::Choice {
                            choice,
                            probabilities,
                            confidence,
                        },
                    ) => {
                        answers.push(DecisionAnswerView {
                            key: q.key.clone(),
                            kind: DecisionQuestionKind::Choice,
                            choice: Some(choice.clone()),
                            score: None,
                            noul: None,
                            yes: None,
                            confidence: *confidence,
                            probabilities: probabilities
                                .iter()
                                .map(|(k, p)| DecisionProbabilityView {
                                    key: k.clone(),
                                    probability: *p,
                                })
                                .collect(),
                        });
                    }
                    (
                        DecisionQuestionKind::Score,
                        DecisionAnswer::Score {
                            score,
                            probabilities,
                            confidence,
                            ..
                        },
                    ) => {
                        answers.push(DecisionAnswerView {
                            key: q.key.clone(),
                            kind: DecisionQuestionKind::Score,
                            choice: None,
                            score: Some(*score),
                            noul: None,
                            yes: None,
                            confidence: *confidence,
                            probabilities: probabilities
                                .iter()
                                .enumerate()
                                .map(|(idx, (k, p))| DecisionProbabilityView {
                                    key: q
                                        .criteria
                                        .get(idx)
                                        .map_or_else(|| k.clone(), |c| c.key.clone()),
                                    probability: *p,
                                })
                                .collect(),
                        });
                    }
                    (DecisionQuestionKind::Noul, DecisionAnswer::Noul { noul, confidence }) => {
                        let p = noul.clamp(0.0, 1.0);
                        answers.push(DecisionAnswerView {
                            key: q.key.clone(),
                            kind: DecisionQuestionKind::Noul,
                            choice: None,
                            score: None,
                            noul: Some(p),
                            yes: Some(p >= 0.5),
                            confidence: *confidence,
                            probabilities: vec![
                                DecisionProbabilityView {
                                    key: "yes".to_owned(),
                                    probability: p,
                                },
                                DecisionProbabilityView {
                                    key: "no".to_owned(),
                                    probability: (1.0 - p).clamp(0.0, 1.0),
                                },
                            ],
                        });
                    }
                    (_, other) => {
                        return Ok(self.degraded(&format!(
                            "S1 backend returned mismatched answer variant for `{}`: {other:?}",
                            q.key
                        )));
                    }
                }
            }

            let mut warning_parts = Vec::new();
            for q in &req.questions {
                if let Some(meta) = batch.answer_meta.get(&q.key) {
                    if meta.abstain == Some(true) {
                        warning_parts.push(format!("GAP_DECISION_ABSTAIN({})", q.key));
                    } else if meta.route.as_deref() == Some("review") {
                        warning_parts.push(format!("GAP_DECISION_REVIEW({})", q.key));
                    }
                    // Intentionally never gate or warn solely on informational `meta.unbound`.
                }
            }
            if batch.truncated {
                warning_parts.push(format!(
                    "GAP_DECISION_TRUNCATED(dropped={})",
                    batch.state_tokens_dropped
                ));
            }
            let warning = if warning_parts.is_empty() {
                None
            } else {
                Some(warning_parts.join("; "))
            };

            Ok(DecisionBatchView {
                status: DecisionStatus::Completed,
                model: batch.model,
                router: self.router_id.clone(),
                input_tokens: batch.input_tokens,
                output_tokens: 0,
                answers,
                warning,
            })
        })
    }
}

#[cfg(feature = "s1")]
#[derive(Debug)]
struct SharedDecisionBackend<B>(Arc<B>);

#[cfg(feature = "s1")]
impl<B: DecisionBackend> DecisionBackend for SharedDecisionBackend<B> {
    fn model_id(&self) -> &str {
        self.0.model_id()
    }

    fn head_max_len(&self) -> usize {
        self.0.head_max_len()
    }

    fn score_choice<'a>(
        &'a self,
        state_jcs: &'a str,
        question: &'a str,
        options: &'a [GroupOption],
    ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
        self.0.score_choice(state_jcs, question, options)
    }

    fn score_choice_with_timeout<'a>(
        &'a self,
        state_jcs: &'a str,
        question: &'a str,
        options: &'a [GroupOption],
        timeout: Duration,
    ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
        self.0
            .score_choice_with_timeout(state_jcs, question, options, timeout)
    }
}

/// Wired discovery plane instance produced by [`wire_s1_discovery`] or [`wire_s1_with_backend`].
#[derive(Debug, Clone)]
pub struct WiredS1Discovery {
    /// Concrete [`RouteDiscoveryService`] erased over [`RoutingModel`].
    pub discovery: Arc<RouteDiscoveryService<Arc<dyn RoutingModel>>>,
    /// Non-generative decision service backing `Query.gap.decide` (`GQL-025`, `INV-17`).
    pub decision_service: Arc<dyn DecisionEvaluationService>,
    /// Active primary router identifier (`"baseline"` or `"s1:<model_id>"`).
    router_id: String,
    /// `true` iff a System-1 backend was loaded and attached (`false` when baseline or degraded).
    pub using_s1: bool,
    /// Startup degradation warning emitted when System-1 loading fell back to baseline (`INV-17`).
    pub degraded_startup_warning: Option<String>,
}

impl WiredS1Discovery {
    /// Returns the object-safe [`DiscoveryService`] trait object handle.
    #[must_use]
    pub fn as_discovery_service(&self) -> Arc<dyn DiscoveryService> {
        Arc::clone(&self.discovery) as Arc<dyn DiscoveryService>
    }

    /// Returns the primary configured router identifier (`"baseline"` or `"s1:<model_id>"`).
    #[must_use]
    pub fn router_id(&self) -> &str {
        &self.router_id
    }
}

fn build_service(
    router: Arc<dyn RoutingModel>,
    cfg: &S1WiringConfig,
) -> Arc<RouteDiscoveryService<Arc<dyn RoutingModel>>> {
    let mut service =
        RouteDiscoveryService::new(router, cfg.embedder.clone(), cfg.discovery.clone());
    if let Some(factory) = &cfg.visibility_factory {
        service = service.with_visibility_factory(Arc::clone(factory));
    }
    Arc::new(service)
}

#[derive(Debug, Clone)]
struct StartupDegradedDecisionService {
    model: String,
    warning: String,
}

impl DecisionEvaluationService for StartupDegradedDecisionService {
    fn evaluate_decisions<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _req: DecideBatchRequest,
    ) -> BoxFuture<'a, GapResult<DecisionBatchView>> {
        let model = self.model.clone();
        let warning = self.warning.clone();
        Box::pin(async move {
            Ok(DecisionBatchView {
                status: DecisionStatus::Degraded,
                model,
                router: "baseline".to_owned(),
                input_tokens: 0,
                output_tokens: 0,
                answers: Vec::new(),
                warning: Some(warning),
            })
        })
    }
}

fn configured_model_label(mode: &S1BackendMode) -> String {
    match mode {
        S1BackendMode::Disabled => "none".to_owned(),
        S1BackendMode::CalibratedInMemory { .. } => "laya-candle".to_owned(),
        S1BackendMode::LayaOrt { model } => model.clone().unwrap_or_else(|| "laya-ort".to_owned()),
        S1BackendMode::Safetensors { weights_path, .. } => {
            format!("safetensors:{}", weights_path.display())
        }
        S1BackendMode::HttpSidecar { endpoint, .. } => format!("http-sidecar:{endpoint}"),
        S1BackendMode::ReceptronLaya { model, .. } => {
            format!(
                "receptron-laya:{}",
                model.as_deref().unwrap_or("convaiinnovations/laya")
            )
        }
        S1BackendMode::LayaServe { model, .. } => {
            format!(
                "laya-serve:{}",
                model.as_deref().unwrap_or("convaiinnovations/laya")
            )
        }
        S1BackendMode::Jev { model, .. } => {
            format!("jev:{}", model.as_deref().unwrap_or("jev-latest"))
        }
        S1BackendMode::JevLts { model, .. } => {
            format!("jev:{}", model.as_deref().unwrap_or("jev-1.16.0"))
        }
        S1BackendMode::GeminiDecision1 { model, .. } => {
            format!("gemini:{}", model.as_deref().unwrap_or("gemini-decision-1"))
        }
        S1BackendMode::GeminiDecisions { model, .. } => {
            format!("gemini:{}", model.as_deref().unwrap_or("gemini-decision-2"))
        }
    }
}

fn baseline_fallback(cfg: &S1WiringConfig, warning: Option<String>) -> WiredS1Discovery {
    let router: Arc<dyn RoutingModel> = Arc::new(BaselineRouter::default());
    let router_id = router.id().to_owned();
    let discovery = build_service(router, cfg);
    let scrubbed_warning =
        warning.map(|w| gap_sec::vault::Redactor::new().redact_error_message(&w));
    let decision_service: Arc<dyn DecisionEvaluationService> = match &scrubbed_warning {
        Some(warn_msg) => Arc::new(StartupDegradedDecisionService {
            model: configured_model_label(&cfg.mode),
            warning: warn_msg.clone(),
        }),
        None => Arc::new(DisabledDecisionService),
    };
    WiredS1Discovery {
        discovery,
        decision_service,
        router_id,
        using_s1: false,
        degraded_startup_warning: scrubbed_warning,
    }
}

#[cfg(feature = "s1")]
fn resolve_remote_tls_config(
    provider_name: &str,
    endpoint: &str,
    cfg: &S1WiringConfig,
) -> Result<Option<gap_net::tls::TlsClientConfig>, String> {
    let trimmed = endpoint.trim();
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        if let Some(ca_pem) = cfg.tls_ca_pem.as_deref()
            && let Ok(pqc_mode) = crate::enrich_wiring::parse_pqc_tls_mode(&cfg.pqc_tls_mode)
        {
            return Ok(gap_net::tls::TlsClientConfig::from_pem_with_pqc(
                ca_pem, None, None, pqc_mode,
            )
            .ok());
        }
        return Ok(None);
    }

    let pqc_mode = crate::enrich_wiring::parse_pqc_tls_mode(&cfg.pqc_tls_mode).map_err(|_| {
        format!(
            "GAP_DISCOVERY_DEGRADED: invalid `router.pqc_tls_mode` `{}` for `{provider_name}`; falling back to baseline router",
            cfg.pqc_tls_mode.trim()
        )
    })?;

    if let Some(ca_pem) = cfg.tls_ca_pem.as_deref() {
        return gap_net::tls::TlsClientConfig::from_pem_with_pqc(ca_pem, None, None, pqc_mode)
            .map(Some)
            .map_err(|err| {
                format!(
                    "GAP_DISCOVERY_DEGRADED: failed to decode `router.tls_ca_secret` PEM for `{provider_name}` `{endpoint}`: {err}; falling back to baseline router"
                )
            });
    }

    if cfg.use_system_ca_bundle {
        let Some(bundle_pem) = crate::enrich_wiring::resolve_system_ca_bundle_pem() else {
            return Err(format!(
                "GAP_DISCOVERY_DEGRADED: `{provider_name}` https:// endpoint `{endpoint}` requires `router.tls_ca_secret` or a readable system CA bundle; falling back to baseline router"
            ));
        };
        return gap_net::tls::TlsClientConfig::from_pem_bundle_with_pqc(
            &bundle_pem,
            None,
            None,
            pqc_mode,
        )
        .map(Some)
        .map_err(|err| {
            format!(
                "GAP_DISCOVERY_DEGRADED: system CA bundle contains no valid WebPKI roots for `{provider_name}` `{endpoint}`: {err}; falling back to baseline router"
            )
        });
    }

    Err(format!(
        "GAP_DISCOVERY_DEGRADED: `{provider_name}` https:// endpoint `{endpoint}` requires `router.tls_ca_secret` when `router.use_system_ca_bundle = false`; falling back to baseline router"
    ))
}

#[cfg(feature = "s1")]
fn wire_s1_with_multihead<B>(backend: B, cfg: &S1WiringConfig) -> WiredS1Discovery
where
    B: DecisionBackend + MultiHeadDecisionBackend + 'static,
{
    let shared = Arc::new(backend);
    let mut wired = wire_s1_with_backend(SharedDecisionBackend(Arc::clone(&shared)), cfg);
    let timeout = Duration::from_millis(cfg.discovery.s1_timeout_ms.max(1));
    let mut decision_svc = S1DecisionService::new(shared, wired.router_id.clone(), timeout);
    if let Some(ref redactor) = cfg.secret_redactor {
        decision_svc = decision_svc.with_redactor(Arc::clone(redactor));
    }
    wired.decision_service = Arc::new(decision_svc);
    wired
}

/// Wires GAP discovery from `cfg`, loading optional System-1 weights fail-safe (`INV-17`).
///
/// Missing, corrupt, or precision-mismatched weight/tokenizer files never fail gateway startup:
/// a `GAP_DISCOVERY_DEGRADED` warning is recorded and [`BaselineRouter`] serves discovery cleanly.
#[cfg(feature = "s1")]
#[must_use]
pub fn wire_s1_discovery(cfg: &S1WiringConfig) -> WiredS1Discovery {
    match &cfg.mode {
        S1BackendMode::Disabled => baseline_fallback(cfg, None),
        S1BackendMode::CalibratedInMemory { precision } => {
            wire_s1_with_multihead(LayaCandle::calibrated_default(*precision), cfg)
        }
        S1BackendMode::LayaOrt { model } => {
            let msg = format!(
                "GAP_DISCOVERY_DEGRADED: router.provider = `laya_ort` (model={model:?}) requires external ONNX runtime checkpoint; falling back to baseline router"
            );
            tracing::warn!(model = ?model, "laya_ort runtime unavailable; falling back to BaselineRouter");
            baseline_fallback(cfg, Some(msg))
        }
        S1BackendMode::Safetensors {
            weights_path,
            vocab_path,
            precision,
        } => {
            let tokenizer_res = match vocab_path.as_deref() {
                Some(path) => LayaTokenizer::from_vocab_json(path),
                None => Ok(LayaTokenizer::builtin_default()),
            };
            let backend_res = tokenizer_res.and_then(|tokenizer| {
                LayaCandle::from_safetensors_mmap(weights_path, tokenizer, *precision)
            });
            match backend_res {
                Ok(model) => wire_s1_with_multihead(model, cfg),
                Err(err) => {
                    let msg = format!(
                        "GAP_DISCOVERY_DEGRADED: failed to load S1 weights `{}`: {err}; falling back to baseline router",
                        weights_path.display()
                    );
                    tracing::warn!(
                        weights_path = %weights_path.display(),
                        error = %err,
                        "S1 weights unavailable; falling back to BaselineRouter"
                    );
                    baseline_fallback(cfg, Some(msg))
                }
            }
        }
        S1BackendMode::HttpSidecar {
            endpoint,
            allow_loopback,
        } => {
            let sc_cfg = if *allow_loopback {
                SidecarConfig::loopback(endpoint)
            } else {
                SidecarConfig::strict(endpoint)
            };
            match HttpSidecar::new(sc_cfg) {
                Ok(sidecar) => wire_s1_with_multihead(sidecar, cfg),
                Err(err) => baseline_fallback(
                    cfg,
                    Some(format!(
                        "GAP_DISCOVERY_DEGRADED: failed to initialize HttpSidecar `{endpoint}`: {err}; falling back to baseline router"
                    )),
                ),
            }
        }
        S1BackendMode::ReceptronLaya {
            endpoint,
            model,
            allow_loopback,
        } => {
            let tls = match resolve_remote_tls_config("receptron_laya", endpoint, cfg) {
                Ok(tls) => tls,
                Err(msg) => {
                    tracing::warn!(
                        provider = "receptron_laya",
                        error = %msg,
                        "S1 TLS setup failed; falling back to BaselineRouter"
                    );
                    return baseline_fallback(cfg, Some(msg));
                }
            };
            let mut rc = if *allow_loopback {
                ReceptronLayaConfig::loopback(endpoint)
            } else {
                ReceptronLayaConfig::strict(endpoint)
            }
            .with_optional_tls(tls);
            rc.model = model
                .clone()
                .unwrap_or_else(|| RECEPTON_LAYA_DEFAULT_MODEL.to_owned());
            wire_s1_with_multihead(ReceptronLayaBackend::new(rc), cfg)
        }
        S1BackendMode::LayaServe {
            endpoint,
            model,
            api_key,
            allow_loopback,
            min_confidence,
            max_len,
        } => {
            let tls = match resolve_remote_tls_config("laya_serve", endpoint, cfg) {
                Ok(tls) => tls,
                Err(msg) => {
                    tracing::warn!(
                        provider = "laya_serve",
                        error = %msg,
                        "S1 TLS setup failed; falling back to BaselineRouter"
                    );
                    return baseline_fallback(cfg, Some(msg));
                }
            };
            let base = if *allow_loopback {
                LayaServeConfig::loopback(endpoint, api_key.clone())
            } else {
                LayaServeConfig::strict(endpoint, api_key.clone())
            };
            let effective_model = model
                .clone()
                .unwrap_or_else(|| LAYA_SERVE_DEFAULT_MODEL.to_owned());
            let lc = base
                .with_optional_tls(tls)
                .with_model(effective_model)
                .with_min_confidence(*min_confidence)
                .with_max_len(*max_len);
            wire_s1_with_multihead(LayaServeBackend::new(lc), cfg)
        }
        S1BackendMode::Jev {
            endpoint,
            model,
            api_key,
            allow_loopback,
        } => {
            let tls = match resolve_remote_tls_config("jev", endpoint, cfg) {
                Ok(tls) => tls,
                Err(msg) => {
                    tracing::warn!(
                        provider = "jev",
                        error = %msg,
                        "S1 TLS setup failed; falling back to BaselineRouter"
                    );
                    return baseline_fallback(cfg, Some(msg));
                }
            };
            let mut jc = if *allow_loopback {
                JevConfig::loopback(endpoint, api_key.clone())
            } else {
                JevConfig::strict(endpoint, api_key.clone())
            }
            .with_optional_tls(tls);
            jc.model = model
                .clone()
                .unwrap_or_else(|| JEV_DEFAULT_MODEL.to_owned());
            wire_s1_with_multihead(JevBackend::new(jc), cfg)
        }
        S1BackendMode::JevLts {
            endpoint,
            model,
            api_key,
            allow_loopback,
        } => {
            let tls = match resolve_remote_tls_config("jev_lts", endpoint, cfg) {
                Ok(tls) => tls,
                Err(msg) => {
                    tracing::warn!(
                        provider = "jev_lts",
                        error = %msg,
                        "S1 TLS setup failed; falling back to BaselineRouter"
                    );
                    return baseline_fallback(cfg, Some(msg));
                }
            };
            let mut jc = if *allow_loopback {
                JevConfig::loopback_lts(endpoint, api_key.clone())
            } else {
                JevConfig::strict_lts(endpoint, api_key.clone())
            }
            .with_optional_tls(tls);
            jc.model = model
                .clone()
                .unwrap_or_else(|| JEV_LTS_DEFAULT_MODEL.to_owned());
            wire_s1_with_multihead(JevBackend::new(jc), cfg)
        }
        S1BackendMode::GeminiDecision1 {
            endpoint,
            model,
            api_key,
            allow_loopback,
        } => {
            let tls = match resolve_remote_tls_config("gemini_decision_1", endpoint, cfg) {
                Ok(tls) => tls,
                Err(msg) => {
                    tracing::warn!(
                        provider = "gemini_decision_1",
                        error = %msg,
                        "S1 TLS setup failed; falling back to BaselineRouter"
                    );
                    return baseline_fallback(cfg, Some(msg));
                }
            };
            let mut gc = if *allow_loopback {
                GeminiDecisionConfig::loopback(endpoint, api_key.clone())
            } else {
                GeminiDecisionConfig::strict(endpoint, api_key.clone())
            }
            .with_optional_tls(tls);
            gc.model = model
                .clone()
                .unwrap_or_else(|| GEMINI_DECISION_1_DEFAULT_MODEL.to_owned());
            wire_s1_with_multihead(GeminiDecisionBackend::new(gc), cfg)
        }
        S1BackendMode::GeminiDecisions {
            endpoint,
            model,
            api_key,
            allow_loopback,
        } => {
            let tls = match resolve_remote_tls_config("gemini_decisions", endpoint, cfg) {
                Ok(tls) => tls,
                Err(msg) => {
                    tracing::warn!(
                        provider = "gemini_decisions",
                        error = %msg,
                        "S1 TLS setup failed; falling back to BaselineRouter"
                    );
                    return baseline_fallback(cfg, Some(msg));
                }
            };
            let mut gc = if *allow_loopback {
                GeminiDecisionConfig::loopback_v2(endpoint, api_key.clone())
            } else {
                GeminiDecisionConfig::strict_v2(endpoint, api_key.clone())
            }
            .with_optional_tls(tls);
            gc.model = model
                .clone()
                .unwrap_or_else(|| GEMINI_DECISION_2_DEFAULT_MODEL.to_owned());
            wire_s1_with_multihead(GeminiDecisionBackend::new(gc), cfg)
        }
    }
}

/// Wires GAP discovery from `cfg`, falling back cleanly to [`BaselineRouter`] when the `s1`
/// crate feature is disabled (`INV-17`, `FED-014`).
#[cfg(not(feature = "s1"))]
#[must_use]
pub fn wire_s1_discovery(cfg: &S1WiringConfig) -> WiredS1Discovery {
    match &cfg.mode {
        S1BackendMode::Disabled => baseline_fallback(cfg, None),
        other => {
            let msg = format!(
                "GAP_DISCOVERY_DEGRADED: router mode {other:?} requires `gap-server` feature `s1` (`INV-17`); falling back to baseline router"
            );
            tracing::warn!(mode = ?other, "s1 feature disabled; falling back to BaselineRouter");
            baseline_fallback(cfg, Some(msg))
        }
    }
}

/// Wires an arbitrary [`DecisionBackend`] wrapped in [`TokioTimeoutBackend`] and
/// [`S1RouterAdapter`] into [`RouteDiscoveryService`].
#[must_use]
pub fn wire_s1_with_backend<B: DecisionBackend + 'static>(
    backend: B,
    cfg: &S1WiringConfig,
) -> WiredS1Discovery {
    let wrapped = TokioTimeoutBackend::new(backend);
    let adapter: Arc<dyn RoutingModel> =
        Arc::new(S1RouterAdapter::new(wrapped, cfg.adapter.clone()));
    let router_id = adapter.id().to_owned();
    let discovery = build_service(adapter, cfg);
    WiredS1Discovery {
        discovery,
        decision_service: Arc::new(DisabledDecisionService),
        router_id,
        using_s1: true,
        degraded_startup_warning: None,
    }
}

#[cfg(test)]
mod minimal_tests {
    use super::*;

    // spec: FED-014, INV-17
    #[test]
    fn wire_s1_discovery_falls_back_cleanly_to_baseline_when_disabled() {
        let cfg = S1WiringConfig::default();
        let wired = wire_s1_discovery(&cfg);
        assert!(!wired.using_s1);
        assert_eq!(wired.router_id(), "baseline");
        assert!(wired.degraded_startup_warning.is_none());
    }

    // spec: FED-014, INV-17
    #[cfg(not(feature = "s1"))]
    #[test]
    fn wire_s1_discovery_records_degraded_warning_when_s1_feature_disabled() {
        let mut cfg = S1WiringConfig::default();
        cfg.mode = S1BackendMode::CalibratedInMemory {
            precision: Precision::F16,
        };
        let wired = wire_s1_discovery(&cfg);
        assert!(!wired.using_s1);
        assert_eq!(wired.router_id(), "baseline");
        let warning = wired
            .degraded_startup_warning
            .as_deref()
            .expect("missing s1 feature must emit degraded startup warning");
        assert!(warning.contains("GAP_DISCOVERY_DEGRADED"));
        assert!(warning.contains("feature `s1`"));
    }
}

#[cfg(all(test, feature = "s1", feature = "adapter-openapi"))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Instant;

    use axum::body::Body;
    use gap_core::config::{BranchProtocol, BranchSpec};
    use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
    use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
    use gap_core::snapshot::{
        BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CapabilityGroup, CostHint,
        Endpoint, Example, OpKind, OperationDescriptor, Protocol, SideEffect, SideEffectLevel,
        Snapshot, TrustTier,
    };
    use gap_core::traits::{DiscoveryOutcome, DiscoveryRequest, ElementKind};
    use gap_index::{ElementDoc, HybridElementIndex, HybridIndexConfig};
    use gap_mcp::outbound::fake::{FakeCall, FakeMcpServer, FakeTool, ServerEra};
    use gap_mcp::outbound::transport::http::HttpTransport;
    use gap_mcp::outbound::{McpConfig, McpConnector};
    use gap_ngc_openapi::{
        AuthConfig, OpenApiConfig, OpenApiConnector, StaticCredentialSource, Upstream,
        UpstreamError, UpstreamRequest, UpstreamResponse,
    };
    use gap_ql::with_gap_builtins;
    use gap_s1::LayaConfig;
    use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
    use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    use super::*;
    use crate::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
    };

    const DEV_KEY: &str = "gap_dev_skeleton_key_01";

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    #[derive(Debug, Clone, Default)]
    struct FakeShopUpstream;

    impl Upstream for FakeShopUpstream {
        async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
            let pq = request.path_and_query.as_str();
            let (path, _query) = pq.split_once('?').unwrap_or((pq, ""));
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

            let body_val = match path {
                "/customers/1" => json!({"id": 1, "name": "Ada Lovelace", "tier": "vip"}),
                "/orders" => json!([
                    {"id": 101, "customer_id": 1, "total_cents": 4200, "status": "paid"}
                ]),
                _ => {
                    return Ok(UpstreamResponse {
                        status: StatusCode::NOT_FOUND,
                        headers,
                        body: br#"{"error":"not_found"}"#.to_vec(),
                    });
                }
            };
            Ok(UpstreamResponse {
                status: StatusCode::OK,
                headers,
                body: serde_json::to_vec(&body_val).unwrap(),
            })
        }
    }

    fn build_fake_mcp_server() -> FakeMcpServer {
        let server = FakeMcpServer::new(ServerEra::Modern);
        let mut tool = FakeTool::new(
            "customer_notes",
            json!({
                "type": "object",
                "required": ["customer_id"],
                "additionalProperties": false,
                "properties": {
                    "customer_id": { "type": "integer", "minimum": 1 }
                }
            }),
        );
        tool.description = "Fetch account notes for a shop customer id.".to_owned();
        server.set_tools(vec![tool]);
        server.set_call_handler(|name, args| {
            if name == "customer_notes" {
                let cid = args
                    .get("customer_id")
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                FakeCall::Reply(json!({
                    "content": [{"type": "text", "text": format!("notes for {cid}")}],
                    "structuredContent": {
                        "customer_id": cid,
                        "notes": [{"note_id": "n-1", "customer_id": cid, "summary": "VIP note"}]
                    },
                    "isError": false
                }))
            } else {
                FakeCall::Error(-32602, "unknown tool".to_owned())
            }
        });
        server
    }

    #[derive(Debug, Default)]
    struct FakeBranchFactory;

    impl BranchFactory for FakeBranchFactory {
        fn build_branch<'a>(
            &'a self,
            server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            Box::pin(async move {
                match branch.protocol {
                    BranchProtocol::Openapi => {
                        let doc_bytes =
                            server_file.openapi_document(&branch.id).ok_or_else(|| {
                                BranchBuildError::ConnectorInit {
                                    branch_id: branch.id.clone(),
                                    reason: "missing preloaded OpenAPI bytes".to_owned(),
                                }
                            })?;
                        let spec = branch.openapi.as_ref().unwrap();
                        let cfg = OpenApiConfig {
                            connector_id: branch.id.to_string(),
                            base_url: spec.base_url.clone(),
                            allow_insecure_upstream: spec.allow_insecure_upstream,
                            auth: AuthConfig::None,
                            ..OpenApiConfig::default()
                        };
                        let creds = StaticCredentialSource::new();
                        let connector = OpenApiConnector::from_document_bytes(
                            doc_bytes,
                            cfg,
                            &creds,
                            FakeShopUpstream,
                        )
                        .map_err(|err| {
                            BranchBuildError::ConnectorInit {
                                branch_id: branch.id.clone(),
                                reason: err.to_string(),
                            }
                        })?;
                        wrap_connector(&branch.id, connector).await
                    }
                    BranchProtocol::Mcp => {
                        let fake_mcp = build_fake_mcp_server();
                        let transport =
                            Arc::new(HttpTransport::new(fake_mcp.http_client(), 1 << 20));
                        let mcp_cfg = McpConfig {
                            connector_id: branch.id.to_string(),
                            ..McpConfig::default()
                        };
                        let connector = McpConnector::new(transport, mcp_cfg).map_err(|err| {
                            BranchBuildError::ConnectorInit {
                                branch_id: branch.id.clone(),
                                reason: err.to_string(),
                            }
                        })?;
                        let mut runtime = wrap_connector(&branch.id, connector).await?;
                        runtime.handle = Box::new((runtime.handle, fake_mcp));
                        Ok(runtime)
                    }
                    _ => Err(BranchBuildError::ConnectorInit {
                        branch_id: branch.id.clone(),
                        reason: "non-openapi/mcp branches are not supported by FakeBranchFactory"
                            .to_owned(),
                    }),
                }
            })
        }
    }

    fn make_group_id(tag: &str) -> GroupId {
        let mut bytes = [0u8; 16];
        for (idx, b) in tag.bytes().take(16).enumerate() {
            bytes[idx] = b;
        }
        GroupId::from_bytes(bytes)
    }

    fn make_op(
        branch: &BranchId,
        name: &str,
        group_tag: &str,
        sdl: &str,
        intent: &str,
    ) -> Arc<OperationDescriptor> {
        let id = OperationId::from_parts(branch, name).expect("valid operation id");
        Arc::new(OperationDescriptor {
            id,
            group: make_group_id(group_tag),
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint::default(),
            desc_hash: [1u8; 32],
            sdl: Arc::from(sdl),
            examples: vec![Example {
                intent: intent.to_owned(),
                positive: true,
                query_snippet: None,
            }],
        })
    }

    fn make_branch(
        slug: &str,
        synopsis: &str,
        ops: Vec<Arc<OperationDescriptor>>,
    ) -> BranchDescriptor {
        BranchDescriptor {
            uid: BranchUid::new_v7(),
            id: BranchId::new(slug).expect("valid branch id"),
            protocol: Protocol::Rest,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: format!("https://{slug}.internal"),
                transport: "http".to_owned(),
            },
            spec_hash: [3u8; 32],
            pinned_desc_hash: [3u8; 32],
            capabilities: Capabilities::default(),
            limits: BranchLimits::default(),
            synopsis: synopsis.to_owned(),
            operations: ops,
            status: BranchStatus::Active,
            node_categories: Vec::new(),
            edge_predicates: Vec::new(),
            subgraph_query: false,
        }
    }

    fn make_multi_branch_snapshot() -> Arc<Snapshot> {
        let sdl = r#"
            type Invoice @key(fields: "id") { id: ID! status: String! amountCents: Int! }
            type Shipment @key(fields: "id") { id: ID! carrier: String! etaDays: Int! }
            type Query {
                billingInvoiceStatus(invoiceId: ID!): Invoice
                shippingParcelTrack(parcelId: ID!): Shipment
            }
        "#;
        let schema = with_gap_builtins(sdl).expect("valid schema").into_inner();
        let tenant = TenantId::default_tenant();

        let b_billing = BranchId::new("billing").unwrap();
        let b_shipping = BranchId::new("shipping").unwrap();
        let op_billing = make_op(
            &b_billing,
            "billingInvoiceStatus",
            "grp-billing",
            "billingInvoiceStatus(invoiceId: ID!): Invoice",
            "billing invoice details and payment status",
        );
        let op_shipping = make_op(
            &b_shipping,
            "shippingParcelTrack",
            "grp-shipping",
            "shippingParcelTrack(parcelId: ID!): Shipment",
            "shipping parcel tracking and carrier delivery estimates",
        );

        let br_billing = make_branch(
            "billing",
            "Billing invoices and ledger payments",
            vec![Arc::clone(&op_billing)],
        );
        let br_shipping = make_branch(
            "shipping",
            "Shipping parcel carrier tracking",
            vec![Arc::clone(&op_shipping)],
        );

        let docs = vec![
            ElementDoc::new(
                op_billing.id.as_str(),
                ElementKind::Operation,
                "billingInvoiceStatus",
            )
            .with_tenant(tenant.clone())
            .with_branch_uid(br_billing.uid)
            .with_operation_id(op_billing.id.clone())
            .with_path("Query.billingInvoiceStatus")
            .with_text("billing invoice details payment ledger refund status")
            .with_examples(vec!["find billing invoice status".to_owned()]),
            ElementDoc::new(
                op_shipping.id.as_str(),
                ElementKind::Operation,
                "shippingParcelTrack",
            )
            .with_tenant(tenant)
            .with_branch_uid(br_shipping.uid)
            .with_operation_id(op_shipping.id.clone())
            .with_path("Query.shippingParcelTrack")
            .with_text("shipping parcel delivery tracking carrier customs events")
            .with_examples(vec!["track shipping parcel delivery".to_owned()]),
        ];
        let index = HybridElementIndex::build(docs, HybridIndexConfig::default())
            .expect("build hybrid index");

        let mut snap = Snapshot::empty(7);
        snap.schema = Arc::new(schema);
        snap.index = Arc::new(index);
        snap.groups.insert(
            op_billing.group.clone(),
            Arc::new(CapabilityGroup {
                id: op_billing.group.clone(),
                signature_sdl: Arc::from("Query.billingInvoiceStatus(invoiceId: ID!): Invoice"),
                members: vec![(br_billing.uid, op_billing.id.clone())],
            }),
        );
        snap.groups.insert(
            op_shipping.group.clone(),
            Arc::new(CapabilityGroup {
                id: op_shipping.group.clone(),
                signature_sdl: Arc::from("Query.shippingParcelTrack(parcelId: ID!): Shipment"),
                members: vec![(br_shipping.uid, op_shipping.id.clone())],
            }),
        );
        snap.branches.insert(br_billing.uid, Arc::new(br_billing));
        snap.branches.insert(br_shipping.uid, Arc::new(br_shipping));
        Arc::new(snap)
    }

    fn make_ctx(snapshot: Arc<Snapshot>) -> RequestContext {
        let tenant = TenantId::default_tenant();
        RequestContext::try_new(
            BranchUid::new_v7().as_uuid(),
            tenant.clone(),
            Principal::new("agent-wiring-test", PrincipalKind::Agent, tenant),
            Instant::now() + Duration::from_secs(30),
            Budget::new(10_000),
            TraceCtx::generate_root(false),
            0,
            None,
            snapshot,
        )
        .expect("valid RequestContext")
    }

    #[derive(Debug)]
    enum StubMode {
        Hang,
        FailImmediate,
    }

    #[derive(Debug)]
    struct FaultyDecisionBackend {
        mode: StubMode,
        observed: Mutex<Vec<String>>,
    }

    impl FaultyDecisionBackend {
        fn hanging() -> Self {
            Self {
                mode: StubMode::Hang,
                observed: Mutex::new(Vec::new()),
            }
        }

        fn failing() -> Self {
            Self {
                mode: StubMode::FailImmediate,
                observed: Mutex::new(Vec::new()),
            }
        }
    }

    impl DecisionBackend for FaultyDecisionBackend {
        fn model_id(&self) -> &str {
            "faulty-stub"
        }

        fn score_choice<'a>(
            &'a self,
            state_jcs: &'a str,
            _question: &'a str,
            _options: &'a [GroupOption],
        ) -> BoxFuture<'a, GapResult<Vec<f32>>> {
            Box::pin(async move {
                self.observed.lock().unwrap().push(state_jcs.to_owned());
                match self.mode {
                    StubMode::Hang => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok(Vec::new())
                    }
                    StubMode::FailImmediate => Err(GapError::new(
                        ErrorCode::DiscoveryDegraded,
                        "synthetic S1 backend down",
                    )),
                }
            })
        }
    }

    // spec: INV-17, RTE-044
    #[tokio::test]
    async fn inv_17_disabled_and_missing_weights_fall_back_cleanly_and_gateway_executes_queries() {
        let disabled_cfg = S1WiringConfig::from_profile(Profile::Prod);
        assert!(!disabled_cfg.discovery.privacy.store_queries);
        let disabled = wire_s1_discovery(&disabled_cfg);
        assert!(!disabled.using_s1);
        assert_eq!(disabled.router_id(), "baseline");
        assert!(disabled.degraded_startup_warning.is_none());

        let dir = TempDir::new().unwrap();
        let missing_path = dir.path().join("nonexistent-laya.safetensors");
        let mut missing_cfg = S1WiringConfig::from_profile(Profile::Dev);
        missing_cfg.mode = S1BackendMode::Safetensors {
            weights_path: missing_path,
            vocab_path: None,
            precision: Precision::F16,
        };
        let fallback = wire_s1_discovery(&missing_cfg);
        assert!(!fallback.using_s1);
        assert_eq!(fallback.router_id(), "baseline");
        assert!(
            fallback
                .degraded_startup_warning
                .as_deref()
                .is_some_and(|w| w.contains("GAP_DISCOVERY_DEGRADED"))
        );

        let snap = make_multi_branch_snapshot();
        let ctx = make_ctx(snap);
        let res = fallback
            .as_discovery_service()
            .resolve(
                &ctx,
                DiscoveryRequest {
                    intent: "find billing invoice status".to_owned(),
                    top_k: 3,
                    scopes: Vec::new(),
                },
            )
            .await
            .expect("baseline discovery succeeds even when weights are missing");
        assert_eq!(res.router, "baseline");
        assert!(!res.candidates.is_empty());

        // Assemble full gateway without S1 weights and confirm /healthz, /graphql, and /mcp remain green (`INV-17`).
        let skeleton_dir = repo_root().join("examples/walking-skeleton");
        let isolated_dir = dir.path().join("walking-skeleton-isolated");
        std::fs::create_dir_all(&isolated_dir).unwrap();
        std::fs::copy(skeleton_dir.join("gap.toml"), isolated_dir.join("gap.toml")).unwrap();
        std::fs::copy(
            skeleton_dir.join("shop.openapi.json"),
            isolated_dir.join("shop.openapi.json"),
        )
        .unwrap();
        let sf = ServerFile::load(isolated_dir.join("gap.toml")).unwrap();
        let assembled = assemble(&sf, &FakeBranchFactory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        let gql_req = Request::builder()
            .method(Method::POST)
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .header(ACCEPT, "application/graphql-response+json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "query": "{ customer(id: 1) { id name tier } orders(customer_id: 1) { id total_cents status } customer_notes(customer_id: 1) }"
                }))
                .unwrap(),
            ))
            .unwrap();
        let gql_resp = app.clone().oneshot(gql_req).await.unwrap();
        assert_eq!(gql_resp.status(), StatusCode::OK);
        let gql_bytes = axum::body::to_bytes(gql_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let gql_json: Value = serde_json::from_slice(&gql_bytes).unwrap();
        assert_eq!(gql_json["data"]["customer"]["name"], json!("Ada Lovelace"));
        assert_eq!(gql_json["data"]["customer_notes"]["customer_id"], json!(1));

        let mcp_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "server/discover")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let mcp_resp = app.oneshot(mcp_req).await.unwrap();
        assert_eq!(mcp_resp.status(), StatusCode::OK);
    }

    // spec: INV-17, RTE-044, RTE-045
    #[tokio::test]
    async fn inv_17_s1_timeout_and_down_backend_degrade_to_baseline_with_warning() {
        let snap = make_multi_branch_snapshot();
        let ctx = make_ctx(snap);

        // 1. Hung backend preempted by `TokioTimeoutBackend` within s1_timeout_ms budget (`RTE-044`).
        let mut hang_cfg = S1WiringConfig::from_profile(Profile::Dev);
        hang_cfg.discovery.enforce_calibration_for_s1 = false;
        hang_cfg.discovery.s1_timeout_ms = 25;
        let wired_hang = wire_s1_with_backend(FaultyDecisionBackend::hanging(), &hang_cfg);
        assert!(wired_hang.using_s1);

        let t0 = Instant::now();
        let res_hang = wired_hang
            .discovery
            .resolve_detailed(
                &ctx,
                gap_route::ResolveConstraints::default(),
                "find billing invoice status",
            )
            .await
            .expect("timeout must gracefully fall back to baseline");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "TokioTimeoutBackend should preempt hung S1 well under 500ms, took {elapsed:?}"
        );
        assert_eq!(res_hang.router, "baseline");
        assert!(
            res_hang
                .warnings
                .iter()
                .any(|w| w == "GAP_DISCOVERY_DEGRADED"),
            "warnings={:?}",
            res_hang.warnings
        );
        assert!(!res_hang.candidates.is_empty());

        // 2. Unreachable Jev / Gemini providers also fall back cleanly via `BaselineRouter` (`RTE-049`, `INV-17`).
        let mut remote_cfg = S1WiringConfig::from_profile(Profile::Dev);
        remote_cfg.discovery.enforce_calibration_for_s1 = false;
        remote_cfg.mode = S1BackendMode::GeminiDecision1 {
            endpoint: "http://127.0.0.1:9".to_owned(),
            model: None,
            api_key: Some(SecretString::new("canary_secret_wiring".to_owned())),
            allow_loopback: true,
        };
        let wired_gemini = wire_s1_discovery(&remote_cfg);
        assert!(wired_gemini.using_s1);
        let res_remote_err = wired_gemini
            .discovery
            .resolve_detailed(
                &ctx,
                gap_route::ResolveConstraints::default(),
                "find billing invoice status",
            )
            .await
            .expect("unreachable Gemini Decision 1 falls back cleanly");
        assert_eq!(res_remote_err.router, "baseline");
        assert!(!res_remote_err.candidates.is_empty());

        // 3. Immediate backend error also falls back to BaselineRouter (`INV-17`).
        let mut down_cfg = S1WiringConfig::from_profile(Profile::Dev);
        down_cfg.discovery.enforce_calibration_for_s1 = false;
        let wired_down = wire_s1_with_backend(FaultyDecisionBackend::failing(), &down_cfg);
        let res_down = wired_down
            .discovery
            .resolve_detailed(
                &ctx,
                gap_route::ResolveConstraints::default(),
                "track shipping parcel delivery",
            )
            .await
            .expect("down backend must gracefully degrade to baseline");
        assert_eq!(res_down.router, "baseline");
        assert!(
            res_down
                .warnings
                .iter()
                .any(|w| w == "GAP_DISCOVERY_DEGRADED")
        );
        assert_ne!(res_down.outcome, DiscoveryOutcome::Abstained);
    }

    // spec: RTE-030, RTE-041, RTE-042, INV-17
    #[tokio::test]
    async fn s1_adapter_wired_laya_candle_safetensors_ranks_groups_end_to_end() {
        let dir = TempDir::new().unwrap();
        let weights_path = dir.path().join("laya-f16.safetensors");
        LayaCandle::write_deterministic_checkpoint(
            &weights_path,
            &LayaConfig::reference_architecture(),
            Precision::F16,
        )
        .expect("write deterministic F16 checkpoint");

        let mut cfg = S1WiringConfig::from_profile(Profile::Dev);
        cfg.discovery.enforce_calibration_for_s1 = false;
        cfg.discovery.s1_timeout_ms = 2_000;
        cfg.mode = S1BackendMode::Safetensors {
            weights_path,
            vocab_path: None,
            precision: Precision::F16,
        };

        let wired = wire_s1_discovery(&cfg);
        assert!(wired.using_s1);
        assert!(wired.degraded_startup_warning.is_none());
        assert!(wired.router_id().starts_with("s1:laya-candle:f16:"));

        let snap = make_multi_branch_snapshot();
        let ctx = make_ctx(snap);
        let detailed = wired
            .discovery
            .resolve_detailed(
                &ctx,
                gap_route::ResolveConstraints::default(),
                "find billing invoice status details",
            )
            .await
            .expect("S1 end-to-end resolution succeeds");

        assert!(
            detailed.router.starts_with("s1:laya-candle:f16:"),
            "router={}",
            detailed.router
        );
        assert!(
            !detailed
                .warnings
                .iter()
                .any(|w| w == "GAP_DISCOVERY_DEGRADED"),
            "unexpected degradation warnings: {:?}",
            detailed.warnings
        );
        assert!(!detailed.candidates.is_empty());
        assert_eq!(detailed.candidates[0].branch.as_str(), "billing");
    }

    // spec: GQL-025, RTE-050, INV-17, GQL-022
    #[tokio::test]
    async fn query_gap_decide_graphql_and_mcp_enforce_bounds_zero_output_tokens_and_clean_degradation()
     {
        use crate::assemble::{AssembleExtras, assemble_with_embedders_persisted_store_and_extras};
        use crate::embed_wiring::ConfiguredEmbedders;

        let dir = TempDir::new().unwrap();
        let skeleton_dir = repo_root().join("examples/walking-skeleton");
        let isolated_dir = dir.path().join("decide-ws");
        std::fs::create_dir_all(&isolated_dir).unwrap();
        std::fs::copy(skeleton_dir.join("gap.toml"), isolated_dir.join("gap.toml")).unwrap();
        std::fs::copy(
            skeleton_dir.join("shop.openapi.json"),
            isolated_dir.join("shop.openapi.json"),
        )
        .unwrap();
        let sf = ServerFile::load(isolated_dir.join("gap.toml")).unwrap();

        // 1) Disabled System-1 degrades cleanly with status = UNAVAILABLE and outputTokens = 0 (`INV-17`).
        let disabled_assembled = assemble(&sf, &FakeBranchFactory).await.unwrap();
        let disabled_app = gap_transport::router(Arc::clone(&disabled_assembled.app_state));
        let decide_query = r#"
            query {
              gap {
                decide(input: {
                  state: { query: "read order invoices" },
                  questions: [
                    {
                      key: "route",
                      kind: CHOICE,
                      instructions: "Pick target group",
                      criteria: [
                        { key: "billing", description: "Invoices and payments" },
                        { key: "shipping", description: "Parcels and tracking" }
                      ]
                    },
                    {
                      key: "clarity",
                      kind: SCORE,
                      instructions: "Score request clarity",
                      criteria: [
                        { key: "low", description: "vague" },
                        { key: "high", description: "specific" }
                      ]
                    },
                    {
                      key: "safe",
                      kind: NOUL,
                      instructions: "Is this read-only?"
                    }
                  ]
                }) {
                  status
                  model
                  router
                  inputTokens
                  outputTokens
                  warning
                  answers {
                    key
                    kind
                    choice
                    score
                    noul
                    yes
                    confidence
                    probabilities { key probability }
                  }
                }
              }
            }
        "#;

        let req_unavail = Request::builder()
            .method(Method::POST)
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .header(ACCEPT, "application/graphql-response+json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": decide_query })).unwrap(),
            ))
            .unwrap();
        let resp_unavail = disabled_app.clone().oneshot(req_unavail).await.unwrap();
        let status_unavail = resp_unavail.status();
        let raw_unavail = axum::body::to_bytes(resp_unavail.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(
            status_unavail,
            StatusCode::OK,
            "unexpected status body={}",
            String::from_utf8_lossy(&raw_unavail)
        );
        let body_unavail: Value = serde_json::from_slice(&raw_unavail).unwrap();
        assert_eq!(
            body_unavail["data"]["gap"]["decide"]["status"],
            json!("UNAVAILABLE")
        );
        assert_eq!(
            body_unavail["data"]["gap"]["decide"]["outputTokens"],
            json!(0)
        );
        assert!(
            body_unavail["data"]["gap"]["decide"]["warning"]
                .as_str()
                .is_some()
        );

        // 2) Enabled LayaCandle System-1 returns COMPLETED with Choice/Score/Noul and outputTokens == 0 (`GQL-025`).
        let enabled_assembled = assemble_with_embedders_persisted_store_and_extras(
            &sf,
            &FakeBranchFactory,
            Arc::new(gap_ql::EmptyPersistedStore),
            ConfiguredEmbedders::disabled(),
            AssembleExtras {
                s1_mode_override: Some(S1BackendMode::CalibratedInMemory {
                    precision: Precision::F32,
                }),
                ..AssembleExtras::default()
            },
        )
        .await
        .unwrap();
        let enabled_app = gap_transport::router(Arc::clone(&enabled_assembled.app_state));
        let req_ok = Request::builder()
            .method(Method::POST)
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .header(ACCEPT, "application/graphql-response+json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "query": decide_query })).unwrap(),
            ))
            .unwrap();
        let resp_ok = enabled_app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK);
        let body_ok: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_ok.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let decide = &body_ok["data"]["gap"]["decide"];
        assert_eq!(decide["status"], json!("COMPLETED"), "body={body_ok}");
        assert_eq!(decide["outputTokens"], json!(0));
        assert!(decide["inputTokens"].as_u64().unwrap_or(0) > 0);
        let answers = decide["answers"].as_array().expect("answers array");
        assert_eq!(answers.len(), 3);
        assert!(answers[0]["choice"].as_str().is_some());
        assert!(answers[1]["score"].as_f64().is_some());
        assert!(answers[2]["noul"].as_f64().is_some());
        assert!(answers[2]["yes"].is_boolean());

        // 3) Bounds check: CHOICE with < 2 criteria fails with GAP_VALIDATION_ERROR (`GQL-025`).
        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .header(ACCEPT, "application/graphql-response+json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "query": r#"{ gap { decide(input: { state: {}, questions: [{ key: "q", kind: CHOICE, instructions: "pick", criteria: [{ key: "only", description: "one" }] }] }) { status } } }"#
                }))
                .unwrap(),
            ))
            .unwrap();
        let bad_resp = enabled_app.clone().oneshot(bad_req).await.unwrap();
        let bad_str = String::from_utf8_lossy(
            &axum::body::to_bytes(bad_resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(bad_str.contains("GAP_VALIDATION_ERROR"), "bad={bad_str}");

        // 4) MCP `tools/list` surface stays invariant while `gap_query` executes `Query.gap.decide` (`GQL-022`).
        let list_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/list",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let list_resp = enabled_app.clone().oneshot(list_req).await.unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            list_json["result"]["tools"].as_array().map(Vec::len),
            Some(5)
        );

        let call_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "gap_query")
            .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "gap_query",
                        "arguments": {
                            "query": r#"{ gap { decide(input: { state: { op: "read" }, questions: [{ key: "safe", kind: NOUL, instructions: "Safe?" }] }) { status outputTokens answers { key noul yes } } } }"#
                        },
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let call_resp = enabled_app.oneshot(call_req).await.unwrap();
        assert_eq!(call_resp.status(), StatusCode::OK);
        let call_str = String::from_utf8_lossy(
            &axum::body::to_bytes(call_resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .into_owned();
        assert!(call_str.contains("COMPLETED"), "mcp call={call_str}");
    }
}
