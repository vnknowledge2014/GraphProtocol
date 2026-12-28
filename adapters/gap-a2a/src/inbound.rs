//! Inbound `A2A v1.0` HTTP+JSON, JSON-RPC 2.0, and SSE [`HttpModule`] facade (`CMP-020`, `CMP-021`, `CMP-023`, `INV-20`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gap_core::clock::{Clock, SystemClock};
use gap_core::config::A2aSectionConfig;
use gap_core::context::{AttrValue, RequestContext};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::TenantId;
use gap_core::snapshot::TrustTier;
use gap_core::traits::{
    BoxFuture, DiscoveryRequest, DiscoveryResolution, DiscoveryService, HttpExchangeRequest,
    HttpExchangeResponse, HttpModule,
};
use gap_core::transport_mode::{ATTR_TRANSPORT_FINGERPRINT, TransportOrigin};
use gap_sec::crypto::Ed25519SigningKey;
use gap_sec::json::JsonValue;
use gap_sec::vault::Redactor;

use crate::card::{AgentCardConfig, RuntimeProfile, build_agent_card_with_profile_and_redactor};
use crate::wire::{
    A2A_CONTENT_TYPE, A2A_EXTENSIONS_HEADER, A2A_PROTOCOL_VERSION, A2A_VERSION_HEADER, A2aArtifact,
    A2aMessage, A2aPart, A2aRole, A2aStreamEvent, A2aTask, A2aTaskState, A2aTaskStatus,
    DEFAULT_A2A_MAX_HOPS, FLEET_INSPECT_ACTION, FLEET_RUNTIME_PATH, GAP_TRACE_EXT_URI,
    TraceExtension, as_f64, encode_http_sse_stream, encode_jsonrpc_sse_stream, opt_string,
    parse_optional_map, parse_optional_string_list, req_string,
};

const PREFIXES: &[&str] = &[
    "/.well-known/agent-card.json",
    "/a2a",
    "/message:send",
    "/message:stream",
    "/tasks",
];

/// Inbound `SendMessage` request mode/metadata extracted from HTTP+JSON or JSON-RPC (`CMP-021`).
#[derive(Debug, Clone, PartialEq)]
pub struct InboundSendRequest {
    /// Incoming user message (`ROLE_USER` expected).
    pub message: A2aMessage,
    /// When `true`, return immediately after queueing instead of blocking for completion (`Q-13`).
    pub return_immediately: bool,
    /// Merged request + message trace metadata.
    pub trace: TraceExtension,
    /// Optional opaque routing tenant echoed from `AgentInterface.tenant` (`SEC-010`: routing hint only).
    pub routing_tenant: Option<String>,
}

/// Backend contract bridging `gap-a2a` inbound RPCs onto `TaskEngine` / execution (`CMP-021`).
///
/// Implementations **MUST** derive authorization and partition keys solely from
/// `ctx.tenant_scope()` and never from A2A payload `tenant` routing hints (`SEC-010`, `INV-09`).
pub trait A2aTaskBackend: Send + Sync + std::fmt::Debug {
    /// Submits a GAP-QL `SINGLE` task derived from a structured `{ gapql, variables }` part.
    fn submit_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        gapql: String,
        variables: Option<JsonValue>,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>>;

    /// Resumes an interrupted task (`TASK_STATE_INPUT_REQUIRED`) via `message.taskId` (`Q-14`).
    fn resume_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>>;

    /// Reads current task state within `ctx.tenant_scope()`.
    fn get_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>>;

    /// Lists tasks visible to `ctx.tenant_scope()` optionally filtered by `context_id`.
    fn list_tasks<'a>(
        &'a self,
        ctx: &'a RequestContext,
        context_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, GapResult<Vec<A2aTask>>>;

    /// Requests idempotent cancellation (`RUN-084`, `CMP-021`).
    fn cancel_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<A2aTask>>;

    /// Emits `SubscribeToTask` / `SendStreamingMessage` events starting with the `Task` snapshot (`Q-14`).
    fn subscribe_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Vec<A2aStreamEvent>>>;

    /// Persists a discovery/resolution task (completed or `INPUT_REQUIRED`) so `GetTask`,
    /// `ListTasks`, and `message.taskId` continuation can observe or resume it (`CMP-021`).
    fn record_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task: A2aTask,
    ) -> BoxFuture<'a, GapResult<()>>;

    /// Optional hook invoked for natural-language `{ text }` `SendMessage` / `SendStreamingMessage`
    /// requests when neither `message.taskId` nor a structured `{ gapql }` data part is present
    /// (`CMP-029`, `ADR-047`).
    ///
    /// Returning `Ok(None)` preserves the default deterministic `CMP-021` `gap.resolve` flow.
    /// Returning `Ok(Some(task))` instructs `A2aFacade` to stamp `INV-20` `TraceExtension`
    /// metadata onto `task.metadata` and persist it via [`Self::record_task`].
    fn handle_text_message<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _intent: &'a str,
        _req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        Box::pin(async { Ok(None) })
    }
}

const DEFAULT_MAX_A2A_REQUEST_BYTES: usize = 512 * 1024;
const MAX_STORED_TASKS: usize = 4_096;
const DEFAULT_TASK_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

/// Optional caller-supplied branch visibility predicate filtering advertised `AgentCard` skills (`INV-05`).
pub type BranchVisibilityPredicate =
    dyn Fn(&RequestContext, &gap_core::snapshot::BranchDescriptor) -> bool + Send + Sync;

/// Coarse hardware load snapshot exposed via opt-in `T0/T1` fleet introspection (`PROF-005`..`PROF-007`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FleetHardwareLoad {
    /// Available accelerator VRAM in megabytes.
    pub vram_free_mb: u64,
    /// Number of active inference/execution slots.
    pub active_slots: u32,
    /// Warm model identifiers (unconditionally redacted of secrets/tokens).
    pub warm_models: Vec<String>,
}

impl FleetHardwareLoad {
    /// Encodes a redacted JSON DOM representation.
    #[must_use]
    pub fn to_redacted_json_value(&self) -> JsonValue {
        self.to_redacted_json_value_with_redactor(&Redactor::new())
    }

    /// Encodes a redacted JSON DOM representation using `redactor`.
    #[must_use]
    pub fn to_redacted_json_value_with_redactor(&self, redactor: &Redactor) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "vram_free_mb".to_owned(),
            JsonValue::Int(i64::try_from(self.vram_free_mb).unwrap_or(i64::MAX)),
        );
        obj.insert(
            "active_slots".to_owned(),
            JsonValue::Int(i64::from(self.active_slots)),
        );
        let warm = self
            .warm_models
            .iter()
            .map(|m| JsonValue::String(redact_fleet_field(m, redactor)))
            .collect();
        obj.insert("warm_models".to_owned(), JsonValue::Array(warm));
        JsonValue::Object(obj)
    }

    fn to_json_value_presanitized(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "vram_free_mb".to_owned(),
            JsonValue::Int(i64::try_from(self.vram_free_mb).unwrap_or(i64::MAX)),
        );
        obj.insert(
            "active_slots".to_owned(),
            JsonValue::Int(i64::from(self.active_slots)),
        );
        let warm = self
            .warm_models
            .iter()
            .map(|m| JsonValue::String(m.clone()))
            .collect();
        obj.insert("warm_models".to_owned(), JsonValue::Array(warm));
        JsonValue::Object(obj)
    }

    /// Parses [`FleetHardwareLoad`] from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on invalid types.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let map = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "hardware_load must be a JSON object",
            )
        })?;
        let vram_free_mb = map
            .get("vram_free_mb")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "hardware_load.vram_free_mb must be a non-negative integer",
                )
            })?;
        let active_slots = map
            .get("active_slots")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "hardware_load.active_slots must be a non-negative integer",
                )
            })?;
        let warm_models = parse_optional_string_list(map.get("warm_models"))?;
        Ok(Self {
            vram_free_mb,
            active_slots,
            warm_models,
        })
    }
}

/// Allowed sampling bounds returned inside Tier-2 opt-in [`FleetRuntimeDescriptor`] (`PROF-005`).
#[derive(Debug, Clone, PartialEq)]
pub struct SamplingBounds {
    /// Minimum permitted sampling temperature.
    pub min_temperature: f64,
    /// Maximum permitted sampling temperature.
    pub max_temperature: f64,
    /// Hard maximum generated output tokens.
    pub max_output_tokens: u32,
    /// Whether deterministic seeding is supported.
    pub supports_seed: bool,
}

impl SamplingBounds {
    /// Encodes to JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "min_temperature".to_owned(),
            JsonValue::Float(if self.min_temperature.is_finite() {
                self.min_temperature
            } else {
                0.0
            }),
        );
        obj.insert(
            "max_temperature".to_owned(),
            JsonValue::Float(if self.max_temperature.is_finite() {
                self.max_temperature
            } else {
                0.0
            }),
        );
        obj.insert(
            "max_output_tokens".to_owned(),
            JsonValue::Int(i64::from(self.max_output_tokens)),
        );
        obj.insert(
            "supports_seed".to_owned(),
            JsonValue::Bool(self.supports_seed),
        );
        JsonValue::Object(obj)
    }

    /// Parses [`SamplingBounds`] from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on invalid bounds or types.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let map = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "sampling_bounds must be a JSON object",
            )
        })?;
        let min_temperature = map.get("min_temperature").and_then(as_f64).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "sampling_bounds.min_temperature must be a finite number",
            )
        })?;
        let max_temperature = map.get("max_temperature").and_then(as_f64).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "sampling_bounds.max_temperature must be a finite number",
            )
        })?;
        if max_temperature < min_temperature {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "sampling_bounds.max_temperature must be >= min_temperature",
            ));
        }
        let max_output_tokens = map
            .get("max_output_tokens")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "sampling_bounds.max_output_tokens must be a non-negative integer",
                )
            })?;
        let supports_seed = map
            .get("supports_seed")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        Ok(Self {
            min_temperature,
            max_temperature,
            max_output_tokens,
            supports_seed,
        })
    }
}

/// Tier-2 opt-in `T0/T1` fleet runtime descriptor returned by `/a2a/v1/fleet/runtime`
/// (`PROF-005`..`PROF-007`, `INV-09`, `INV-15`, `SEC-083`).
///
/// Only allowlisted runtime metadata fields are serialized; secrets, bearer tokens, API keys,
/// DSNs, raw env vars, and system prompts are unconditionally redacted or dropped.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetRuntimeDescriptor {
    /// Logical peer node identifier.
    pub node_id: String,
    /// Owning tenant identifier (`INV-09`; cross-tenant entries are never disclosed).
    pub tenant_id: TenantId,
    /// Effective trust tier (`T0` or `T1`; `T2` entries are strictly excluded, `PROF-006`).
    pub trust_tier: TrustTier,
    /// Runtime backend/provider label (redacted of credentials/URLs).
    pub provider: String,
    /// Coarse model family label (redacted of secrets/tokens).
    pub model_family: String,
    /// Coarse parameter class label (for example `"small"`, `"medium"`, `"large"`).
    pub parameter_class: String,
    /// Optional quantization format label (for example `"q4_k_m"`).
    pub quantization: Option<String>,
    /// Context window capacity in tokens.
    pub context_window: u32,
    /// Optional allowed sampling bounds.
    pub sampling_bounds: Option<SamplingBounds>,
    /// Current hardware load snapshot.
    pub hardware_load: FleetHardwareLoad,
    /// Optional free-form peer description (unconditionally redacted, and spotlighted for `T1`).
    pub description: Option<String>,
}

impl FleetRuntimeDescriptor {
    /// Produces a sanitized copy with all secrets/tokens redacted and `T1` descriptions
    /// spotlighted inside `<gap:untrusted>` (`PROF-007`, `INV-15`, `SEC-083`).
    #[must_use]
    pub fn sanitized(&self) -> Self {
        self.sanitized_with_redactor(&Redactor::new())
    }

    /// Produces a sanitized copy using `redactor`, idempotently wrapping `T1` descriptions
    /// at most once in `<gap:untrusted>` (`PROF-007`, `INV-15`, `SEC-083`).
    #[must_use]
    pub fn sanitized_with_redactor(&self, redactor: &Redactor) -> Self {
        let node_id = redact_fleet_field(&self.node_id, redactor);
        let description = self.description.as_deref().map(|raw| {
            if self.trust_tier == TrustTier::T1 {
                let candidate = unwrap_clean_spotlight(&node_id, TrustTier::T1, raw).unwrap_or(raw);
                let cleaned = redact_fleet_field(candidate, redactor);
                spotlight_peer_text(&node_id, TrustTier::T1, &cleaned)
            } else {
                redact_fleet_field(raw, redactor)
            }
        });
        Self {
            node_id,
            tenant_id: self.tenant_id.clone(),
            trust_tier: self.trust_tier,
            provider: redact_fleet_field(&self.provider, redactor),
            model_family: redact_fleet_field(&self.model_family, redactor),
            parameter_class: redact_fleet_field(&self.parameter_class, redactor),
            quantization: self
                .quantization
                .as_deref()
                .map(|q| redact_fleet_field(q, redactor)),
            context_window: self.context_window,
            sampling_bounds: self.sampling_bounds.clone(),
            hardware_load: FleetHardwareLoad {
                vram_free_mb: self.hardware_load.vram_free_mb,
                active_slots: self.hardware_load.active_slots,
                warm_models: self
                    .hardware_load
                    .warm_models
                    .iter()
                    .map(|m| redact_fleet_field(m, redactor))
                    .collect(),
            },
            description,
        }
    }

    /// Encodes strictly allowlisted, redacted fields into JSON DOM (`PROF-007`).
    #[must_use]
    pub fn to_redacted_json_value(&self) -> JsonValue {
        self.to_redacted_json_value_with_redactor(&Redactor::new())
    }

    /// Encodes strictly allowlisted, redacted fields into JSON DOM using `redactor` (`PROF-007`).
    #[must_use]
    pub fn to_redacted_json_value_with_redactor(&self, redactor: &Redactor) -> JsonValue {
        self.sanitized_with_redactor(redactor)
            .to_json_value_presanitized()
    }

    fn to_json_value_presanitized(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "node_id".to_owned(),
            JsonValue::String(self.node_id.clone()),
        );
        obj.insert(
            "trust_tier".to_owned(),
            JsonValue::String(trust_tier_str(self.trust_tier).to_owned()),
        );
        obj.insert(
            "provider".to_owned(),
            JsonValue::String(self.provider.clone()),
        );
        obj.insert(
            "model_family".to_owned(),
            JsonValue::String(self.model_family.clone()),
        );
        obj.insert(
            "parameter_class".to_owned(),
            JsonValue::String(self.parameter_class.clone()),
        );
        if let Some(ref q) = self.quantization {
            obj.insert("quantization".to_owned(), JsonValue::String(q.clone()));
        }
        obj.insert(
            "context_window".to_owned(),
            JsonValue::Int(i64::from(self.context_window)),
        );
        if let Some(ref bounds) = self.sampling_bounds {
            obj.insert("sampling_bounds".to_owned(), bounds.to_json_value());
        }
        obj.insert(
            "hardware_load".to_owned(),
            self.hardware_load.to_json_value_presanitized(),
        );
        if let Some(ref desc) = self.description {
            obj.insert("description".to_owned(), JsonValue::String(desc.clone()));
        }
        JsonValue::Object(obj)
    }

    /// Parses a [`FleetRuntimeDescriptor`] scoped to `tenant_id`, ignoring any extra secret keys
    /// and unconditionally redacting values (`PROF-007`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if required allowlisted fields are missing or malformed.
    pub fn from_json_value(val: &JsonValue, tenant_id: TenantId) -> GapResult<Self> {
        let map = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "FleetRuntimeDescriptor must be a JSON object",
            )
        })?;
        let trust_tier = match req_string(map, "trust_tier")?.as_str() {
            "T0" => TrustTier::T0,
            "T1" => TrustTier::T1,
            "T2" => TrustTier::T2,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid FleetRuntimeDescriptor.trust_tier `{other}`"),
                ));
            }
        };
        let context_window = map
            .get("context_window")
            .and_then(JsonValue::as_i64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "FleetRuntimeDescriptor.context_window must be a non-negative integer",
                )
            })?;
        let sampling_bounds = match map.get("sampling_bounds") {
            None | Some(JsonValue::Null) => None,
            Some(sb) => Some(SamplingBounds::from_json_value(sb)?),
        };
        let hardware_load = match map.get("hardware_load") {
            Some(hl) => FleetHardwareLoad::from_json_value(hl)?,
            None => FleetHardwareLoad::default(),
        };
        let desc = Self {
            node_id: req_string(map, "node_id")?,
            tenant_id,
            trust_tier,
            provider: req_string(map, "provider")?,
            model_family: req_string(map, "model_family")?,
            parameter_class: req_string(map, "parameter_class")?,
            quantization: opt_string(map.get("quantization"))?,
            context_window,
            sampling_bounds,
            hardware_load,
            description: opt_string(map.get("description"))?,
        };
        Ok(desc.sanitized())
    }
}

/// Deterministic Cedar authorization hook for `/a2a/v1/fleet/runtime` (`PROF-006`, `INV-04`).
pub trait FleetAuthorizer: Send + Sync + std::fmt::Debug {
    /// Returns `Ok(true)` iff `ctx.principal` is authorized to execute `action`
    /// (`inspect_fleet_runtime`) on `target_tenant`.
    fn authorize_inspect_fleet_runtime(
        &self,
        ctx: &RequestContext,
        target_tenant: &TenantId,
        action: &str,
    ) -> GapResult<bool>;
}

/// Data provider returning tenant-scoped [`FleetRuntimeDescriptor`] entries (`PROF-006`, `INV-09`).
pub trait FleetRuntimeProvider: Send + Sync + std::fmt::Debug {
    /// Collects runtime descriptors visible to `ctx.tenant_scope()`.
    fn collect_fleet_runtimes<'a>(
        &'a self,
        ctx: &'a RequestContext,
    ) -> BoxFuture<'a, GapResult<Vec<FleetRuntimeDescriptor>>>;
}

/// Opt-in policy bundle governing `/a2a/v1/fleet/runtime` (`PROF-001`, `PROF-005`..`PROF-008`).
#[derive(Debug, Clone)]
pub struct FleetIntrospectionPolicy {
    /// `[a2a]` section config (disabled by default: `lite` + `enabled = false`).
    pub config: A2aSectionConfig,
    /// Mandatory Cedar authorizer callback (`None` fails closed with `403 GAP_FORBIDDEN`).
    pub authorizer: Option<Arc<dyn FleetAuthorizer>>,
    /// Tenant-scoped fleet descriptor provider (`None` returns an empty list once authorized).
    pub provider: Option<Arc<dyn FleetRuntimeProvider>>,
    /// Optional shared secret redactor (`None` falls back to [`A2aFacade`]'s shared redactor).
    pub redactor: Option<Arc<Redactor>>,
}

impl Default for FleetIntrospectionPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl FleetIntrospectionPolicy {
    /// Fail-closed default policy with fleet introspection disabled (`PROF-002`, `PROF-005`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            config: A2aSectionConfig::default(),
            authorizer: None,
            provider: None,
            redactor: None,
        }
    }

    /// Constructs an opt-in fleet introspection policy backed by `authorizer` and `provider`.
    #[must_use]
    pub fn new(
        config: A2aSectionConfig,
        authorizer: Arc<dyn FleetAuthorizer>,
        provider: Arc<dyn FleetRuntimeProvider>,
    ) -> Self {
        Self {
            config,
            authorizer: Some(authorizer),
            provider: Some(provider),
            redactor: None,
        }
    }

    /// Attaches a shared secret [`Redactor`] used when sanitizing fleet descriptors (`PROF-007`, `INV-15`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Returns `true` iff both `runtime_profile == Enterprise` and `fleet_introspection.enabled` (`PROF-001`, `PROF-005`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.effective_fleet_introspection_enabled()
    }
}

fn spotlight_delimiters(source_node: &str, trust: TrustTier) -> (String, &'static str) {
    let safe_source: String = source_node
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    let source = if safe_source.is_empty() {
        "peer"
    } else {
        safe_source.as_str()
    };
    let open = format!(
        "<gap:untrusted source=\"{source}\" trust=\"{}\">\n",
        trust_tier_str(trust)
    );
    (open, "\n</gap:untrusted>")
}

fn unwrap_clean_spotlight<'a>(
    source_node: &str,
    trust: TrustTier,
    text: &'a str,
) -> Option<&'a str> {
    let (open, close) = spotlight_delimiters(source_node, trust);
    let inner = text.strip_prefix(&open)?.strip_suffix(close)?;
    let lower = inner.to_ascii_lowercase();
    if lower.contains("<gap:untrusted") || lower.contains("</gap:untrusted") {
        return None;
    }
    Some(inner)
}

/// Neutralizes spoofed `<gap:untrusted>` / `</gap:untrusted>` tags (case-insensitive) and wraps
/// `text` with `<gap:untrusted source="..." trust="...">` (`PROF-007`, `SEC-083`).
#[must_use]
pub fn spotlight_peer_text(source_node: &str, trust: TrustTier, text: &str) -> String {
    let (open, close) = spotlight_delimiters(source_node, trust);
    let neutralized = neutralize_untrusted_tags(text);
    format!("{open}{neutralized}{close}")
}

fn neutralize_untrusted_tags(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let open = "<gap:untrusted";
    let close = "</gap:untrusted";
    while i < input.len() {
        let rest_lower = &lower[i..];
        if rest_lower.starts_with(open) {
            out.push_str("[gap:untrusted");
            i += open.len();
        } else if rest_lower.starts_with(close) {
            out.push_str("[/gap:untrusted");
            i += close.len();
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn redact_fleet_field(raw: &str, redactor: &Redactor) -> String {
    let mut cleaned = redactor.redact_text(raw);
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("system prompt")
        || lower.contains("system_prompt")
        || lower.contains("developer prompt")
    {
        return "***".to_owned();
    }
    if cleaned.contains('\0') {
        cleaned.retain(|c| c != '\0');
    }
    neutralize_untrusted_tags(&cleaned)
}

const fn trust_tier_str(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

fn parse_trust_tier_attr(raw: &str) -> Option<TrustTier> {
    match raw.trim() {
        "T0" | "t0" => Some(TrustTier::T0),
        "T1" | "t1" => Some(TrustTier::T1),
        "T2" | "t2" => Some(TrustTier::T2),
        _ => None,
    }
}

/// Checks server-stamped transport provenance on `ctx.principal` (`PROF-005`, `FED-008`, `OPS-056`).
///
/// Raw client HTTP headers (for example `x-mtls-verified`) are NEVER trusted.
#[must_use]
pub fn is_authenticated_mtls_or_ipc(ctx: &RequestContext) -> bool {
    let Some(origin) = ctx.principal.transport_origin() else {
        return false;
    };
    if origin.is_local_ipc() {
        return true;
    }
    if matches!(
        origin,
        TransportOrigin::OfflineLanPqc | TransportOrigin::HttpServer | TransportOrigin::GrpcServer
    ) {
        return matches!(
            ctx.principal.attrs.get(ATTR_TRANSPORT_FINGERPRINT),
            Some(AttrValue::Text(fp)) if !fp.trim().is_empty()
        );
    }
    false
}

/// Validates a caller's optional `trust_tier` / `caller_trust_tier` principal attribute (`PROF-006`).
fn check_caller_trust_tier(ctx: &RequestContext, max_tier: TrustTier) -> GapResult<()> {
    for key in ["trust_tier", "caller_trust_tier"] {
        if let Some(attr) = ctx.principal.attrs.get(key) {
            let parsed = match attr {
                AttrValue::Text(s) => parse_trust_tier_attr(s),
                _ => None,
            };
            let Some(tier) = parsed else {
                return Err(GapError::new(
                    ErrorCode::Forbidden,
                    format!("invalid caller `{key}` attribute; denying fleet introspection"),
                ));
            };
            if tier == TrustTier::T2 || tier > max_tier {
                return Err(GapError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "caller trust tier {} exceeds fleet introspection ceiling {} (PROF-006)",
                        trust_tier_str(tier),
                        trust_tier_str(max_tier)
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn parse_trace_from_headers(headers: &[(String, String)]) -> GapResult<Option<TraceExtension>> {
    let hop = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-gap-hop"))
        .map(|(_, v)| v.trim());
    let path = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-gap-trace-path"))
        .map(|(_, v)| v.trim());
    if hop.is_none() && path.is_none() {
        return Ok(None);
    }
    let parsed_hop = match hop {
        Some(raw) => raw.parse::<u8>().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "x-gap-hop header must be an integer in 0..=255",
            )
        })?,
        None => 0,
    };
    let parsed_path = path
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(TraceExtension {
        hop: parsed_hop,
        path: parsed_path,
    }))
}

#[derive(Debug, Clone)]
struct StoredTask {
    tenant: TenantId,
    task: A2aTask,
    recorded_at_ms: i64,
}

#[derive(Debug, Default)]
struct TaskStoreState {
    entries: BTreeMap<String, StoredTask>,
    order: VecDeque<(String, i64)>,
}

impl TaskStoreState {
    fn evict(&mut self, now_ms: i64) {
        while let Some((front_id, front_ts)) = self.order.front() {
            let expired = now_ms.saturating_sub(*front_ts) >= DEFAULT_TASK_TTL_MS;
            if expired || self.entries.len() >= MAX_STORED_TASKS {
                let id = front_id.clone();
                let ts = *front_ts;
                self.order.pop_front();
                if self
                    .entries
                    .get(&id)
                    .is_some_and(|e| e.recorded_at_ms == ts)
                {
                    self.entries.remove(&id);
                }
            } else {
                break;
            }
        }
    }

    fn insert_checked(&mut self, tenant: TenantId, task: A2aTask, now_ms: i64) -> GapResult<()> {
        if let Some(existing) = self.entries.get(&task.id)
            && existing.tenant != tenant
        {
            return Err(GapError::new(
                ErrorCode::TenantMismatch,
                format!("task `{}` belongs to another tenant", task.id),
            ));
        }
        if !self.entries.contains_key(&task.id) {
            self.evict(now_ms);
        }
        let id = task.id.clone();
        self.order.push_back((id.clone(), now_ms));
        self.entries.insert(
            id,
            StoredTask {
                tenant,
                task,
                recorded_at_ms: now_ms,
            },
        );
        Ok(())
    }
}

type GapqlExecutor = Arc<
    dyn Fn(&RequestContext, &str, Option<&JsonValue>) -> GapResult<A2aTaskStatus> + Send + Sync,
>;

/// Deterministic, tenant-partitioned in-memory [`A2aTaskBackend`] for adapters and standalone tests.
pub struct InMemoryA2aBackend {
    clock: Arc<dyn Clock>,
    next_id: AtomicU64,
    tasks: Mutex<TaskStoreState>,
    executor: GapqlExecutor,
}

impl std::fmt::Debug for InMemoryA2aBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryA2aBackend")
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

impl InMemoryA2aBackend {
    /// Creates an [`InMemoryA2aBackend`] with a custom synchronous GAP-QL status evaluator.
    #[must_use]
    pub fn with_executor<F>(clock: Arc<dyn Clock>, executor: F) -> Self
    where
        F: Fn(&RequestContext, &str, Option<&JsonValue>) -> GapResult<A2aTaskStatus>
            + Send
            + Sync
            + 'static,
    {
        Self {
            clock,
            next_id: AtomicU64::new(1),
            tasks: Mutex::new(TaskStoreState::default()),
            executor: Arc::new(executor),
        }
    }

    /// Creates a default [`InMemoryA2aBackend`] that echoes completed `{ gapql, variables }` results.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_executor(clock, |ctx, gapql, variables| {
            let mut reply_data = BTreeMap::new();
            reply_data.insert("gapql".to_owned(), JsonValue::String(gapql.to_owned()));
            reply_data.insert(
                "generation".to_owned(),
                JsonValue::Int(i64::try_from(ctx.snapshot.generation).unwrap_or(i64::MAX)),
            );
            if let Some(vars) = variables {
                reply_data.insert("variables".to_owned(), vars.clone());
            }
            Ok(A2aTaskStatus {
                state: A2aTaskState::Completed,
                message: Some(A2aMessage {
                    message_id: format!("msg-{}", ctx.request_id),
                    context_id: None,
                    task_id: None,
                    role: A2aRole::Agent,
                    parts: vec![A2aPart::Data {
                        data: JsonValue::Object(reply_data),
                        media_type: "application/json".to_owned(),
                        metadata: BTreeMap::new(),
                    }],
                    metadata: BTreeMap::new(),
                    extensions: Vec::new(),
                    reference_task_ids: Vec::new(),
                }),
                timestamp: Some(TimestampClockNow::now_or_epoch()),
            })
        })
    }

    /// Directly stores a pre-built task under `tenant` (helpful for setting up `INPUT_REQUIRED` tests).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TenantMismatch`] if `task.id` already exists under another tenant, or
    /// [`ErrorCode::Internal`] if the lock is poisoned.
    pub fn insert_task(&self, tenant: &gap_core::ids::TenantScope, task: A2aTask) -> GapResult<()> {
        let mut guard = self
            .tasks
            .lock()
            .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
        guard.insert_checked(tenant.tenant().clone(), task, self.clock.unix_millis())
    }
}

struct TimestampClockNow;

impl TimestampClockNow {
    fn now_or_epoch() -> gap_core::clock::Timestamp {
        SystemClock.now_timestamp()
    }
}

impl A2aTaskBackend for InMemoryA2aBackend {
    fn submit_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        gapql: String,
        variables: Option<JsonValue>,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async move {
            let seq = self.next_id.fetch_add(1, Ordering::AcqRel);
            let task_id = format!("a2a-task-{seq}");
            let context_id = req
                .message
                .context_id
                .clone()
                .unwrap_or_else(|| format!("a2a-ctx-{seq}"));

            let mut status = if req.return_immediately {
                A2aTaskStatus {
                    state: A2aTaskState::Submitted,
                    message: None,
                    timestamp: Some(self.clock.now_timestamp()),
                }
            } else {
                (self.executor)(ctx, &gapql, variables.as_ref())?
            };
            if status.timestamp.is_none() {
                status.timestamp = Some(self.clock.now_timestamp());
            }

            let mut metadata = BTreeMap::new();
            req.trace.insert_into(&mut metadata);
            let mut artifacts = Vec::new();
            if status.state == A2aTaskState::Completed {
                let mut out_parts = Vec::new();
                if let Some(ref msg) = status.message {
                    out_parts.clone_from(&msg.parts);
                }
                if out_parts.is_empty() {
                    let mut obj = BTreeMap::new();
                    obj.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
                    out_parts.push(A2aPart::Data {
                        data: JsonValue::Object(obj),
                        media_type: "application/json".to_owned(),
                        metadata: BTreeMap::new(),
                    });
                }
                artifacts.push(A2aArtifact {
                    artifact_id: format!("art-{task_id}-1"),
                    name: Some("gapql-result".to_owned()),
                    description: None,
                    parts: out_parts,
                    metadata: BTreeMap::new(),
                    extensions: Vec::new(),
                });
            }

            let task = A2aTask {
                id: task_id.clone(),
                context_id,
                status,
                artifacts,
                history: vec![req.message.clone()],
                metadata,
            };

            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.insert_checked(
                ctx.tenant_scope().tenant().clone(),
                task.clone(),
                self.clock.unix_millis(),
            )?;
            Ok(task)
        })
    }

    fn resume_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
        req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async move {
            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.evict(self.clock.unix_millis());
            let stored = guard.entries.get_mut(task_id).ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;
            if &stored.tenant != ctx.tenant_scope().tenant() {
                return Err(GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                ));
            }
            if stored.task.status.state != A2aTaskState::InputRequired {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "task `{task_id}` is in state {} and cannot accept continuation input",
                        stored.task.status.state.as_wire_str()
                    ),
                ));
            }
            if let Some(ref cid) = req.message.context_id
                && *cid != stored.task.context_id
            {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "continuation message.contextId does not match task contextId",
                ));
            }
            stored.task.history.push(req.message.clone());
            req.trace.insert_into(&mut stored.task.metadata);
            stored.task.status = A2aTaskStatus {
                state: A2aTaskState::Completed,
                message: Some(A2aMessage {
                    message_id: format!("msg-resume-{}", req.message.message_id),
                    context_id: Some(stored.task.context_id.clone()),
                    task_id: Some(stored.task.id.clone()),
                    role: A2aRole::Agent,
                    parts: vec![A2aPart::Text {
                        text: "input accepted; task completed".to_owned(),
                        metadata: BTreeMap::new(),
                    }],
                    metadata: BTreeMap::new(),
                    extensions: Vec::new(),
                    reference_task_ids: Vec::new(),
                }),
                timestamp: Some(self.clock.now_timestamp()),
            };
            Ok(stored.task.clone())
        })
    }

    fn get_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        Box::pin(async move {
            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.evict(self.clock.unix_millis());
            Ok(guard
                .entries
                .get(task_id)
                .filter(|stored| &stored.tenant == ctx.tenant_scope().tenant())
                .map(|stored| stored.task.clone()))
        })
    }

    fn list_tasks<'a>(
        &'a self,
        ctx: &'a RequestContext,
        context_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, GapResult<Vec<A2aTask>>> {
        Box::pin(async move {
            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.evict(self.clock.unix_millis());
            let out = guard
                .entries
                .values()
                .filter(|stored| &stored.tenant == ctx.tenant_scope().tenant())
                .filter(|stored| context_id.is_none_or(|cid| stored.task.context_id == cid))
                .take(limit)
                .map(|stored| stored.task.clone())
                .collect();
            Ok(out)
        })
    }

    fn cancel_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async move {
            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.evict(self.clock.unix_millis());
            let stored = guard.entries.get_mut(task_id).ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;
            if &stored.tenant != ctx.tenant_scope().tenant() {
                return Err(GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                ));
            }
            if !stored.task.status.state.is_terminal() {
                stored.task.status = A2aTaskStatus {
                    state: A2aTaskState::Canceled,
                    message: None,
                    timestamp: Some(self.clock.now_timestamp()),
                };
            }
            Ok(stored.task.clone())
        })
    }

    fn subscribe_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Vec<A2aStreamEvent>>> {
        Box::pin(async move {
            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.evict(self.clock.unix_millis());
            let stored = guard.entries.get(task_id).ok_or_else(|| {
                GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                )
            })?;
            if &stored.tenant != ctx.tenant_scope().tenant() {
                return Err(GapError::new(
                    ErrorCode::TaskNotFound,
                    format!("task `{task_id}` not found"),
                ));
            }
            let mut events = vec![A2aStreamEvent::Task(stored.task.clone())];
            events.push(A2aStreamEvent::StatusUpdate {
                task_id: stored.task.id.clone(),
                context_id: stored.task.context_id.clone(),
                status: stored.task.status.clone(),
                metadata: BTreeMap::new(),
            });
            for (idx, artifact) in stored.task.artifacts.iter().enumerate() {
                events.push(A2aStreamEvent::ArtifactUpdate {
                    task_id: stored.task.id.clone(),
                    context_id: stored.task.context_id.clone(),
                    artifact: artifact.clone(),
                    append: false,
                    last_chunk: idx + 1 == stored.task.artifacts.len(),
                    metadata: BTreeMap::new(),
                });
            }
            Ok(events)
        })
    }

    fn record_task<'a>(
        &'a self,
        ctx: &'a RequestContext,
        task: A2aTask,
    ) -> BoxFuture<'a, GapResult<()>> {
        Box::pin(async move {
            let mut guard = self
                .tasks
                .lock()
                .map_err(|_| GapError::new(ErrorCode::Internal, "a2a task store poisoned"))?;
            guard.insert_checked(
                ctx.tenant_scope().tenant().clone(),
                task,
                self.clock.unix_millis(),
            )
        })
    }
}

/// Configuration for [`A2aFacade`] (`CMP-020`, `CMP-021`, `INV-20`).
#[derive(Debug, Clone)]
pub struct A2aFacadeConfig {
    /// Logical identifier of this GAP gateway node appended to trace paths (`INV-20`).
    pub node_id: String,
    /// Maximum allowed peer hop count (`DEFAULT_A2A_MAX_HOPS = 4`).
    pub max_hops: u8,
    /// Candidate count passed to [`DiscoveryService::resolve`] on text-only messages (`CMP-021`).
    pub resolve_top_k: usize,
    /// Metadata used to build `/.well-known/agent-card.json` (`CMP-020`).
    pub card: AgentCardConfig,
    /// Optional JWS signing `(kid, Ed25519SigningKey)` embedded inline into `AgentCard.signatures[]`.
    pub card_signing: Option<(String, Ed25519SigningKey)>,
    /// Maximum accepted inbound HTTP body size in bytes (`512 KiB` default).
    pub max_request_bytes: usize,
}

impl Default for A2aFacadeConfig {
    fn default() -> Self {
        Self {
            node_id: "gap-node-local".to_owned(),
            max_hops: DEFAULT_A2A_MAX_HOPS,
            resolve_top_k: 8,
            card: AgentCardConfig::default(),
            card_signing: None,
            max_request_bytes: DEFAULT_MAX_A2A_REQUEST_BYTES,
        }
    }
}

/// Inbound `A2A v1.0` [`HttpModule`] facade (`CMP-020`, `CMP-021`, `INV-20`, `PROF-001`..`PROF-008`).
pub struct A2aFacade<B, D> {
    config: A2aFacadeConfig,
    backend: Arc<B>,
    discovery: Arc<D>,
    clock: Arc<dyn Clock>,
    resolve_seq: AtomicU64,
    branch_visibility: Option<Arc<BranchVisibilityPredicate>>,
    runtime_profile: Option<RuntimeProfile>,
    fleet_policy: FleetIntrospectionPolicy,
    redactor: Arc<Redactor>,
}

impl<B: std::fmt::Debug, D: std::fmt::Debug> std::fmt::Debug for A2aFacade<B, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A2aFacade")
            .field("config", &self.config)
            .field("backend", &self.backend)
            .field("discovery", &self.discovery)
            .field("has_branch_visibility", &self.branch_visibility.is_some())
            .field("has_runtime_profile", &self.runtime_profile.is_some())
            .field(
                "fleet_introspection_enabled",
                &self.fleet_policy.is_enabled(),
            )
            .finish_non_exhaustive()
    }
}

impl<B, D> A2aFacade<B, D>
where
    B: A2aTaskBackend + 'static,
    D: DiscoveryService + 'static,
{
    /// Constructs an [`A2aFacade`] over task backend `backend` and discovery service `discovery`.
    #[must_use]
    pub fn new(
        config: A2aFacadeConfig,
        backend: Arc<B>,
        discovery: Arc<D>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            config,
            backend,
            discovery,
            clock,
            resolve_seq: AtomicU64::new(1),
            branch_visibility: None,
            runtime_profile: None,
            fleet_policy: FleetIntrospectionPolicy::disabled(),
            redactor: Arc::new(Redactor::new()),
        }
    }

    /// Attaches an optional branch visibility predicate filtering advertised `AgentCard` skills (`INV-05`).
    #[must_use]
    pub fn with_branch_visibility(mut self, predicate: Arc<BranchVisibilityPredicate>) -> Self {
        self.branch_visibility = Some(predicate);
        self
    }

    /// Attaches a public, fingerprint-free [`RuntimeProfile`] pinned to this facade snapshot (`PROF-002`..`PROF-004`).
    #[must_use]
    pub fn with_runtime_profile(mut self, profile: RuntimeProfile) -> Self {
        self.runtime_profile = Some(profile);
        self
    }

    /// Attaches an opt-in Tier-2 [`FleetIntrospectionPolicy`] gating `/a2a/v1/fleet/runtime` (`PROF-005`..`PROF-008`).
    #[must_use]
    pub fn with_fleet_introspection(mut self, policy: FleetIntrospectionPolicy) -> Self {
        self.fleet_policy = policy;
        self
    }

    /// Attaches a shared secret [`Redactor`] used for `AgentCard` sanitization and fleet runtime
    /// introspection (`PROF-002`, `PROF-007`, `INV-15`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        self.redactor = redactor;
        self
    }

    async fn serve_agent_card(&self, ctx: &RequestContext) -> GapResult<HttpExchangeResponse> {
        let signing = self
            .config
            .card_signing
            .as_ref()
            .map(|(kid, sk)| (kid.as_str(), sk));
        let card = build_agent_card_with_profile_and_redactor(
            &ctx.snapshot,
            &self.config.card,
            self.runtime_profile.as_ref(),
            &self.fleet_policy.config,
            signing,
            None,
            &self.redactor,
            |b| {
                self.branch_visibility
                    .as_ref()
                    .is_none_or(|pred| pred(ctx, b))
            },
        )?;
        Ok(json_response(
            200,
            A2A_CONTENT_TYPE,
            card.to_json_string().into_bytes(),
        ))
    }

    async fn handle_fleet_runtime(
        &self,
        ctx: &RequestContext,
        req: &HttpExchangeRequest,
    ) -> GapResult<HttpExchangeResponse> {
        if !self.fleet_policy.is_enabled() {
            return Ok(fleet_disabled_response());
        }
        Self::validate_a2a_headers(req)?;
        if !req.method.eq_ignore_ascii_case("GET") {
            return Ok(method_not_allowed(&["GET"]));
        }
        if let Err(err) = self.fleet_policy.config.validate() {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::Forbidden,
                format!("fleet introspection policy rejected: {err}"),
            )));
        }
        let max_tier = self.fleet_policy.config.fleet_introspection.max_trust_tier;
        if max_tier == TrustTier::T2 {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::Forbidden,
                "fleet introspection max_trust_tier must never be T2 (PROF-006)",
            )));
        }
        let hdr_trace = parse_trace_from_headers(&req.headers)?;
        let trace = self.advance_trace(ctx, hdr_trace)?;
        if self
            .fleet_policy
            .config
            .fleet_introspection
            .require_mtls_or_ipc
            && !is_authenticated_mtls_or_ipc(ctx)
        {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::Forbidden,
                "fleet introspection requires verified mTLS or local IPC transport (PROF-005)",
            )));
        }
        if let Err(err) = check_caller_trust_tier(ctx, max_tier) {
            return Ok(a2a_http_error_response(&err));
        }
        let Some(ref authorizer) = self.fleet_policy.authorizer else {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::Forbidden,
                "fleet introspection authorizer is not configured (fail-closed, INV-04)",
            )));
        };
        let tenant_scope = ctx.tenant_scope();
        let target_tenant = tenant_scope.tenant();
        let allowed =
            authorizer.authorize_inspect_fleet_runtime(ctx, target_tenant, FLEET_INSPECT_ACTION)?;
        if !allowed {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::Forbidden,
                "caller is denied inspect_fleet_runtime (PROF-006, INV-04)",
            )));
        }
        let raw_entries = match self.fleet_policy.provider {
            Some(ref provider) => provider.collect_fleet_runtimes(ctx).await?,
            None => Vec::new(),
        };
        let redactor = self
            .fleet_policy
            .redactor
            .as_deref()
            .unwrap_or(&self.redactor);
        let max_entries = self.fleet_policy.config.fleet_introspection.max_entries;
        let mut visible: Vec<FleetRuntimeDescriptor> = raw_entries
            .into_iter()
            .filter(|entry| &entry.tenant_id == target_tenant)
            .filter(|entry| entry.trust_tier != TrustTier::T2 && entry.trust_tier <= max_tier)
            .map(|entry| entry.sanitized_with_redactor(redactor))
            .collect();
        visible.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        visible.truncate(max_entries);

        let mut body = BTreeMap::new();
        body.insert(
            "maxTrustTier".to_owned(),
            JsonValue::String(trust_tier_str(max_tier).to_owned()),
        );
        body.insert("hopCount".to_owned(), JsonValue::Int(i64::from(trace.hop)));
        body.insert(
            "tracePath".to_owned(),
            JsonValue::Array(trace.path.into_iter().map(JsonValue::String).collect()),
        );
        body.insert(
            "runtimes".to_owned(),
            JsonValue::Array(
                visible
                    .iter()
                    .map(FleetRuntimeDescriptor::to_json_value_presanitized)
                    .collect(),
            ),
        );
        Ok(json_response(
            200,
            A2A_CONTENT_TYPE,
            JsonValue::Object(body).to_jcs_string().into_bytes(),
        ))
    }

    fn validate_a2a_headers(req: &HttpExchangeRequest) -> GapResult<()> {
        if let Some((_, val)) = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(A2A_VERSION_HEADER))
            && val.trim() != A2A_PROTOCOL_VERSION
        {
            return Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                format!("unsupported A2A-Version `{val}`; expected `{A2A_PROTOCOL_VERSION}`"),
            ));
        }
        Ok(())
    }

    fn advance_trace(
        &self,
        ctx: &RequestContext,
        inbound_trace: Option<TraceExtension>,
    ) -> GapResult<TraceExtension> {
        let ctx_next = ctx.advance_peer_hop(&self.config.node_id, self.config.max_hops)?;
        let merged = match inbound_trace {
            Some(ext) => {
                let mut combined_path = ctx.trace.path.clone();
                for node in ext.path {
                    if !combined_path.iter().any(|existing| existing == &node) {
                        combined_path.push(node);
                    }
                }
                TraceExtension {
                    hop: ext.hop.max(ctx.hop),
                    path: combined_path,
                }
            }
            None => TraceExtension {
                hop: ctx.hop,
                path: ctx.trace.path.clone(),
            },
        };
        let advanced = merged.advance(&self.config.node_id, self.config.max_hops)?;
        Ok(TraceExtension {
            hop: advanced.hop.max(ctx_next.hop),
            path: advanced.path,
        })
    }

    async fn handle_send_message_payload(
        &self,
        ctx: &RequestContext,
        params: &BTreeMap<String, JsonValue>,
    ) -> GapResult<(A2aTask, Vec<A2aStreamEvent>)> {
        let msg_val = params
            .get("message")
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing `message` field"))?;
        let message = A2aMessage::from_json_value(msg_val)?;
        let req_meta = parse_optional_map(params.get("metadata"))?;
        let return_immediately = params
            .get("configuration")
            .and_then(|c| c.get_bool("returnImmediately"))
            .unwrap_or(false);
        let routing_tenant = opt_string(params.get("tenant"))?;

        let msg_trace = TraceExtension::from_metadata(&message.metadata)?;
        let req_trace = TraceExtension::from_metadata(&req_meta)?;
        let inbound_trace = match (msg_trace, req_trace) {
            (Some(mt), Some(rt)) => {
                let mut combined_path = mt.path;
                for node in rt.path {
                    if !combined_path.iter().any(|existing| existing == &node) {
                        combined_path.push(node);
                    }
                }
                Some(TraceExtension {
                    hop: mt.hop.max(rt.hop),
                    path: combined_path,
                })
            }
            (Some(mt), None) => Some(mt),
            (None, Some(rt)) => Some(rt),
            (None, None) => None,
        };
        let trace = self.advance_trace(ctx, inbound_trace)?;
        let send_req = InboundSendRequest {
            message: message.clone(),
            return_immediately,
            trace: trace.clone(),
            routing_tenant,
        };

        if let Some(ref existing_task_id) = message.task_id {
            let resumed = self
                .backend
                .resume_task(ctx, existing_task_id, &send_req)
                .await?;
            let events = build_events_for_task(&resumed);
            return Ok((resumed, events));
        }

        if let Some((gapql, variables)) = extract_gapql_payload(&message)? {
            let task = self
                .backend
                .submit_gapql(ctx, gapql, variables, &send_req)
                .await?;
            let events = build_events_for_task(&task);
            return Ok((task, events));
        }

        // Text-only message => optional dual-mode text-agent hook (`CMP-029`), else
        // deterministic `gap.resolve` returned as artifact (`CMP-021`).
        let intent = collect_text_intent(&message)?;
        if let Some(mut task) = self
            .backend
            .handle_text_message(ctx, &intent, &send_req)
            .await?
        {
            trace.insert_into(&mut task.metadata);
            if task.context_id.trim().is_empty() {
                task.context_id = message
                    .context_id
                    .clone()
                    .unwrap_or_else(|| format!("a2a-ctx-agent-{}", task.id));
            }
            if task.history.is_empty() {
                task.history.push(message);
            }
            self.backend.record_task(ctx, task.clone()).await?;
            let events = build_events_for_task(&task);
            return Ok((task, events));
        }

        let resolution = self
            .discovery
            .resolve(
                ctx,
                DiscoveryRequest {
                    intent,
                    top_k: self.config.resolve_top_k,
                    scopes: ctx.principal.scopes.iter().cloned().collect(),
                },
            )
            .await?;

        let seq = self.resolve_seq.fetch_add(1, Ordering::AcqRel);
        let task_id = format!("a2a-resolve-{seq}");
        let context_id = message
            .context_id
            .clone()
            .unwrap_or_else(|| format!("a2a-ctx-resolve-{seq}"));
        let artifact = A2aArtifact {
            artifact_id: format!("art-resolve-{seq}"),
            name: Some("resolution".to_owned()),
            description: Some("Deterministic GAP discovery resolution subgraph".to_owned()),
            parts: vec![A2aPart::Data {
                data: resolution_to_json(&resolution),
                media_type: "application/json".to_owned(),
                metadata: BTreeMap::new(),
            }],
            metadata: BTreeMap::new(),
            extensions: Vec::new(),
        };
        let mut metadata = BTreeMap::new();
        trace.insert_into(&mut metadata);
        let is_ambiguous = matches!(
            resolution.outcome,
            gap_core::traits::DiscoveryOutcome::Ambiguous
        );
        let status = if is_ambiguous {
            A2aTaskStatus {
                state: A2aTaskState::InputRequired,
                message: Some(A2aMessage {
                    message_id: format!("msg-clarify-{seq}"),
                    context_id: Some(context_id.clone()),
                    task_id: Some(task_id.clone()),
                    role: A2aRole::Agent,
                    parts: vec![A2aPart::Text {
                        text: format!(
                            "Ambiguous intent resolved {} candidates; clarify selection with message.taskId={task_id}",
                            resolution.candidates.len()
                        ),
                        metadata: BTreeMap::new(),
                    }],
                    metadata: BTreeMap::new(),
                    extensions: Vec::new(),
                    reference_task_ids: Vec::new(),
                }),
                timestamp: Some(self.clock.now_timestamp()),
            }
        } else {
            A2aTaskStatus {
                state: A2aTaskState::Completed,
                message: None,
                timestamp: Some(self.clock.now_timestamp()),
            }
        };
        let task = A2aTask {
            id: task_id,
            context_id,
            status,
            artifacts: vec![artifact],
            history: vec![message],
            metadata,
        };
        self.backend.record_task(ctx, task.clone()).await?;
        let events = build_events_for_task(&task);
        Ok((task, events))
    }

    async fn handle_http_json(
        &self,
        ctx: &RequestContext,
        req: HttpExchangeRequest,
    ) -> GapResult<HttpExchangeResponse> {
        let method = req.method.to_ascii_uppercase();
        let path = req.path.as_str();

        if method == "GET" && path == "/.well-known/agent-card.json" {
            return self.serve_agent_card(ctx).await;
        }
        if path == FLEET_RUNTIME_PATH {
            return self.handle_fleet_runtime(ctx, &req).await;
        }
        Self::validate_a2a_headers(&req)?;
        if req.body.len() > self.config.max_request_bytes {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "request body exceeds max_request_bytes ({} bytes)",
                    self.config.max_request_bytes
                ),
            )));
        }

        match (method.as_str(), path) {
            ("POST", "/message:send") => {
                let obj = parse_json_object(&req.body)?;
                match self.handle_send_message_payload(ctx, &obj).await {
                    Ok((task, _)) => {
                        let mut wrap = BTreeMap::new();
                        wrap.insert("task".to_owned(), task.to_json_value());
                        Ok(json_response(
                            200,
                            A2A_CONTENT_TYPE,
                            JsonValue::Object(wrap).to_jcs_string().into_bytes(),
                        ))
                    }
                    Err(err) => Ok(a2a_http_error_response(&err)),
                }
            }
            ("POST", "/message:stream") => {
                let obj = parse_json_object(&req.body)?;
                match self.handle_send_message_payload(ctx, &obj).await {
                    Ok((_, events)) => {
                        let body = encode_http_sse_stream(&events);
                        Ok(sse_response(body))
                    }
                    Err(err) => Ok(a2a_http_error_response(&err)),
                }
            }
            ("GET", "/tasks") => {
                let context_id = req
                    .query
                    .as_deref()
                    .and_then(|q| extract_query_param(q, "contextId"));
                let limit = req
                    .query
                    .as_deref()
                    .and_then(|q| extract_query_param(q, "pageSize"))
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(50)
                    .min(200);
                let tasks = self
                    .backend
                    .list_tasks(ctx, context_id.as_deref(), limit)
                    .await?;
                let mut wrap = BTreeMap::new();
                wrap.insert(
                    "tasks".to_owned(),
                    JsonValue::Array(tasks.iter().map(A2aTask::to_json_value).collect()),
                );
                Ok(json_response(
                    200,
                    A2A_CONTENT_TYPE,
                    JsonValue::Object(wrap).to_jcs_string().into_bytes(),
                ))
            }
            ("POST", "/a2a") => self.handle_jsonrpc(ctx, &req.body).await,
            _ => self.handle_task_subpath(ctx, &method, path).await,
        }
    }

    async fn handle_task_subpath(
        &self,
        ctx: &RequestContext,
        method: &str,
        path: &str,
    ) -> GapResult<HttpExchangeResponse> {
        let Some(rest) = path.strip_prefix("/tasks/") else {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::TaskNotFound,
                format!("unknown A2A route `{path}`"),
            )));
        };
        if let Some(task_id) = rest.strip_suffix(":cancel") {
            if method != "POST" {
                return Ok(method_not_allowed(&["POST"]));
            }
            if task_id.is_empty() || task_id.contains('/') {
                return Ok(a2a_http_error_response(&GapError::new(
                    ErrorCode::ValidationError,
                    "invalid task_id in :cancel path",
                )));
            }
            return match self.backend.cancel_task(ctx, task_id).await {
                Ok(task) => Ok(json_response(
                    200,
                    A2A_CONTENT_TYPE,
                    task.to_json_value().to_jcs_string().into_bytes(),
                )),
                Err(err) => Ok(a2a_http_error_response(&err)),
            };
        }
        if let Some(task_id) = rest.strip_suffix(":subscribe") {
            // `a2a.proto` specifies GET whereas prose docs show POST; accept both (`Q-13`).
            if method != "GET" && method != "POST" {
                return Ok(method_not_allowed(&["GET", "POST"]));
            }
            if task_id.is_empty() || task_id.contains('/') {
                return Ok(a2a_http_error_response(&GapError::new(
                    ErrorCode::ValidationError,
                    "invalid task_id in :subscribe path",
                )));
            }
            return match self.backend.subscribe_task(ctx, task_id).await {
                Ok(events) => Ok(sse_response(encode_http_sse_stream(&events))),
                Err(err) => Ok(a2a_http_error_response(&err)),
            };
        }
        if method != "GET" || rest.is_empty() || rest.contains('/') {
            return Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::TaskNotFound,
                format!("unknown A2A route `{path}`"),
            )));
        }
        match self.backend.get_task(ctx, rest).await? {
            Some(task) => Ok(json_response(
                200,
                A2A_CONTENT_TYPE,
                task.to_json_value().to_jcs_string().into_bytes(),
            )),
            None => Ok(a2a_http_error_response(&GapError::new(
                ErrorCode::TaskNotFound,
                format!("task `{rest}` not found"),
            ))),
        }
    }

    async fn handle_jsonrpc(
        &self,
        ctx: &RequestContext,
        body: &[u8],
    ) -> GapResult<HttpExchangeResponse> {
        let obj = match parse_json_object(body) {
            Ok(parsed) => parsed,
            Err(err) => {
                let parse_err = if err.code() == ErrorCode::ParseError {
                    err
                } else {
                    GapError::new(ErrorCode::ParseError, err.message())
                };
                return Ok(jsonrpc_err(&JsonValue::Null, &parse_err));
            }
        };
        let id = obj.get("id").cloned().unwrap_or(JsonValue::Null);
        if obj.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
            return Ok(jsonrpc_err(
                &id,
                &GapError::new(
                    ErrorCode::ValidationError,
                    "JSON-RPC request must specify \"jsonrpc\": \"2.0\"",
                ),
            ));
        }
        let Some(method) = obj.get("method").and_then(JsonValue::as_str) else {
            return Ok(jsonrpc_err(
                &id,
                &GapError::new(ErrorCode::ValidationError, "JSON-RPC method is required"),
            ));
        };
        let params = obj
            .get("params")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();

        match method {
            "SendMessage" | "message/send" => {
                match self.handle_send_message_payload(ctx, &params).await {
                    Ok((task, _)) => {
                        let mut res = BTreeMap::new();
                        res.insert("task".to_owned(), task.to_json_value());
                        Ok(jsonrpc_ok(&id, JsonValue::Object(res)))
                    }
                    Err(err) => Ok(jsonrpc_err(&id, &err)),
                }
            }
            "SendStreamingMessage" | "message/stream" => {
                match self.handle_send_message_payload(ctx, &params).await {
                    Ok((_, events)) => Ok(sse_response(encode_jsonrpc_sse_stream(&id, &events))),
                    Err(err) => Ok(jsonrpc_err(&id, &err)),
                }
            }
            "GetTask" | "tasks/get" => {
                let Some(task_id) = params.get("id").and_then(JsonValue::as_str) else {
                    return Ok(jsonrpc_err(
                        &id,
                        &GapError::new(ErrorCode::ValidationError, "GetTask requires params.id"),
                    ));
                };
                match self.backend.get_task(ctx, task_id).await {
                    Ok(Some(task)) => Ok(jsonrpc_ok(&id, task.to_json_value())),
                    Ok(None) => Ok(jsonrpc_err(
                        &id,
                        &GapError::new(
                            ErrorCode::TaskNotFound,
                            format!("task `{task_id}` not found"),
                        ),
                    )),
                    Err(err) => Ok(jsonrpc_err(&id, &err)),
                }
            }
            "ListTasks" | "tasks/list" => {
                let context_id = params.get("contextId").and_then(JsonValue::as_str);
                let limit = params
                    .get("pageSize")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(50)
                    .min(200);
                match self.backend.list_tasks(ctx, context_id, limit).await {
                    Ok(tasks) => {
                        let mut res = BTreeMap::new();
                        res.insert(
                            "tasks".to_owned(),
                            JsonValue::Array(tasks.iter().map(A2aTask::to_json_value).collect()),
                        );
                        Ok(jsonrpc_ok(&id, JsonValue::Object(res)))
                    }
                    Err(err) => Ok(jsonrpc_err(&id, &err)),
                }
            }
            "CancelTask" | "tasks/cancel" => {
                let Some(task_id) = params.get("id").and_then(JsonValue::as_str) else {
                    return Ok(jsonrpc_err(
                        &id,
                        &GapError::new(ErrorCode::ValidationError, "CancelTask requires params.id"),
                    ));
                };
                match self.backend.cancel_task(ctx, task_id).await {
                    Ok(task) => Ok(jsonrpc_ok(&id, task.to_json_value())),
                    Err(err) => Ok(jsonrpc_err(&id, &err)),
                }
            }
            "SubscribeToTask" | "tasks/resubscribe" => {
                let Some(task_id) = params.get("id").and_then(JsonValue::as_str) else {
                    return Ok(jsonrpc_err(
                        &id,
                        &GapError::new(
                            ErrorCode::ValidationError,
                            "SubscribeToTask requires params.id",
                        ),
                    ));
                };
                match self.backend.subscribe_task(ctx, task_id).await {
                    Ok(events) => Ok(sse_response(encode_jsonrpc_sse_stream(&id, &events))),
                    Err(err) => Ok(jsonrpc_err(&id, &err)),
                }
            }
            other => Ok(jsonrpc_err(
                &id,
                &GapError::new(
                    ErrorCode::UnsupportedFeature,
                    format!(
                        "unknown A2A method `{other}`; supported methods: SendMessage, SendStreamingMessage, GetTask, ListTasks, CancelTask, SubscribeToTask (legacy aliases: message/send, message/stream, tasks/get, tasks/list, tasks/cancel, tasks/resubscribe)"
                    ),
                ),
            )),
        }
    }
}

impl<B, D> HttpModule for A2aFacade<B, D>
where
    B: A2aTaskBackend + 'static,
    D: DiscoveryService + 'static,
{
    fn module_name(&self) -> &'static str {
        "gap-a2a"
    }

    fn mount_prefixes(&self) -> &'static [&'static str] {
        PREFIXES
    }

    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: HttpExchangeRequest,
    ) -> BoxFuture<'a, GapResult<HttpExchangeResponse>> {
        Box::pin(async move {
            match self.handle_http_json(ctx, req).await {
                Ok(resp) => Ok(resp),
                Err(err) => Ok(a2a_http_error_response(&err)),
            }
        })
    }
}

fn build_events_for_task(task: &A2aTask) -> Vec<A2aStreamEvent> {
    let mut events = vec![
        A2aStreamEvent::Task(task.clone()),
        A2aStreamEvent::StatusUpdate {
            task_id: task.id.clone(),
            context_id: task.context_id.clone(),
            status: task.status.clone(),
            metadata: BTreeMap::new(),
        },
    ];
    for (idx, artifact) in task.artifacts.iter().enumerate() {
        events.push(A2aStreamEvent::ArtifactUpdate {
            task_id: task.id.clone(),
            context_id: task.context_id.clone(),
            artifact: artifact.clone(),
            append: false,
            last_chunk: idx + 1 == task.artifacts.len(),
            metadata: BTreeMap::new(),
        });
    }
    events
}

fn extract_gapql_payload(msg: &A2aMessage) -> GapResult<Option<(String, Option<JsonValue>)>> {
    for part in &msg.parts {
        if let A2aPart::Data { data, .. } = part
            && let Some(gapql_val) = data.get("gapql")
        {
            let gapql = gapql_val
                .as_str()
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "data.gapql must be a GraphQL string",
                    )
                })?
                .to_owned();
            let variables = data.get("variables").cloned();
            return Ok(Some((gapql, variables)));
        }
    }
    Ok(None)
}

fn collect_text_intent(msg: &A2aMessage) -> GapResult<String> {
    let mut segments = Vec::new();
    for part in &msg.parts {
        if let A2aPart::Text { text, .. } = part {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                segments.push(trimmed.to_owned());
            }
        }
    }
    if segments.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "A2A Message must contain non-empty text or data.gapql",
        ));
    }
    Ok(segments.join(" "))
}

fn resolution_to_json(res: &DiscoveryResolution) -> JsonValue {
    let mut obj = BTreeMap::new();
    let outcome_str = match res.outcome {
        gap_core::traits::DiscoveryOutcome::Resolved => "RESOLVED",
        gap_core::traits::DiscoveryOutcome::Ambiguous => "AMBIGUOUS",
        gap_core::traits::DiscoveryOutcome::Abstained => "ABSTAINED",
        gap_core::traits::DiscoveryOutcome::Degraded => "DEGRADED",
    };
    obj.insert(
        "outcome".to_owned(),
        JsonValue::String(outcome_str.to_owned()),
    );
    obj.insert(
        "tokensEstimate".to_owned(),
        JsonValue::Int(i64::from(res.tokens_estimate)),
    );
    obj.insert("router".to_owned(), JsonValue::String(res.router.clone()));
    let candidates = res
        .candidates
        .iter()
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert(
                "elementId".to_owned(),
                JsonValue::String(c.element_id.clone()),
            );
            cm.insert(
                "kind".to_owned(),
                JsonValue::String(format!("{:?}", c.kind).to_ascii_uppercase()),
            );
            cm.insert("score".to_owned(), JsonValue::Float(f64::from(c.score)));
            cm.insert("synopsis".to_owned(), JsonValue::String(c.synopsis.clone()));
            if let Some(ref sdl) = c.sdl {
                cm.insert("sdl".to_owned(), JsonValue::String(sdl.clone()));
            }
            JsonValue::Object(cm)
        })
        .collect();
    obj.insert("candidates".to_owned(), JsonValue::Array(candidates));
    JsonValue::Object(obj)
}

fn parse_json_object(bytes: &[u8]) -> GapResult<BTreeMap<String, JsonValue>> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| GapError::new(ErrorCode::ParseError, "request body is not valid UTF-8"))?;
    let val = JsonValue::parse(raw)?;
    val.as_object()
        .cloned()
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "JSON body must be an object"))
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = char::from(bytes[i + 1]).to_digit(16)?;
                let lo = char::from(bytes[i + 2]).to_digit(16)?;
                let byte = u8::try_from((hi << 4) | lo).ok()?;
                out.push(byte);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && percent_decode(k).as_deref() == Some(key)
        {
            return percent_decode(v);
        }
    }
    None
}

fn json_response(status: u16, content_type: &str, body: Vec<u8>) -> HttpExchangeResponse {
    HttpExchangeResponse {
        status,
        headers: vec![
            ("content-type".to_owned(), content_type.to_owned()),
            (
                A2A_VERSION_HEADER.to_owned(),
                A2A_PROTOCOL_VERSION.to_owned(),
            ),
            (
                A2A_EXTENSIONS_HEADER.to_owned(),
                GAP_TRACE_EXT_URI.to_owned(),
            ),
        ],
        body,
    }
}

fn sse_response(body: String) -> HttpExchangeResponse {
    HttpExchangeResponse {
        status: 200,
        headers: vec![
            (
                "content-type".to_owned(),
                "text/event-stream; charset=utf-8".to_owned(),
            ),
            ("cache-control".to_owned(), "no-cache".to_owned()),
            (
                A2A_VERSION_HEADER.to_owned(),
                A2A_PROTOCOL_VERSION.to_owned(),
            ),
            (
                A2A_EXTENSIONS_HEADER.to_owned(),
                GAP_TRACE_EXT_URI.to_owned(),
            ),
        ],
        body: body.into_bytes(),
    }
}

fn method_not_allowed(allowed: &[&str]) -> HttpExchangeResponse {
    HttpExchangeResponse {
        status: 405,
        headers: vec![
            ("allow".to_owned(), allowed.join(", ")),
            ("content-type".to_owned(), A2A_CONTENT_TYPE.to_owned()),
        ],
        body: b"{}".to_vec(),
    }
}

fn fleet_disabled_response() -> HttpExchangeResponse {
    let mut info = BTreeMap::new();
    info.insert(
        "@type".to_owned(),
        JsonValue::String("type.googleapis.com/google.rpc.ErrorInfo".to_owned()),
    );
    info.insert(
        "reason".to_owned(),
        JsonValue::String(ErrorCode::UnsupportedFeature.to_string()),
    );
    info.insert(
        "domain".to_owned(),
        JsonValue::String("gap-protocol.org".to_owned()),
    );
    let mut body = BTreeMap::new();
    body.insert("code".to_owned(), JsonValue::Int(5));
    body.insert(
        "status".to_owned(),
        JsonValue::String("NOT_FOUND".to_owned()),
    );
    body.insert(
        "message".to_owned(),
        JsonValue::String(
            "fleet runtime introspection is disabled (requires enterprise profile and opt-in)"
                .to_owned(),
        ),
    );
    body.insert(
        "details".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(info)]),
    );
    json_response(
        404,
        A2A_CONTENT_TYPE,
        JsonValue::Object(body).to_jcs_string().into_bytes(),
    )
}

/// Maps [`GapError`] into `google.rpc.Status` + `google.rpc.ErrorInfo` HTTP+JSON error (`Q-15`).
fn a2a_http_error_response(err: &GapError) -> HttpExchangeResponse {
    let (http_status, rpc_code, rpc_status) = match err.code() {
        ErrorCode::ValidationError
        | ErrorCode::ParseError
        | ErrorCode::TypeMismatch
        | ErrorCode::ComplexityExceeded
        | ErrorCode::DepthExceeded => (400, 3_i64, "INVALID_ARGUMENT"),
        ErrorCode::UnsupportedFeature => (400, 12_i64, "UNIMPLEMENTED"),
        ErrorCode::LoopDetected | ErrorCode::HopLimit => (508, 9_i64, "FAILED_PRECONDITION"),
        ErrorCode::TaskNotFound => (404, 5_i64, "NOT_FOUND"),
        ErrorCode::Unauthenticated => (401, 16_i64, "UNAUTHENTICATED"),
        ErrorCode::Forbidden | ErrorCode::TenantMismatch => (403, 7_i64, "PERMISSION_DENIED"),
        ErrorCode::RateLimited => (429, 8_i64, "RESOURCE_EXHAUSTED"),
        ErrorCode::Overloaded => (503, 14_i64, "UNAVAILABLE"),
        ErrorCode::DeadlineExceeded => (504, 4_i64, "DEADLINE_EXCEEDED"),
        _ => (500, 13_i64, "INTERNAL"),
    };
    let mut info = BTreeMap::new();
    info.insert(
        "@type".to_owned(),
        JsonValue::String("type.googleapis.com/google.rpc.ErrorInfo".to_owned()),
    );
    info.insert(
        "reason".to_owned(),
        JsonValue::String(err.code().to_string()),
    );
    info.insert(
        "domain".to_owned(),
        JsonValue::String("gap-protocol.org".to_owned()),
    );

    let mut body = BTreeMap::new();
    body.insert("code".to_owned(), JsonValue::Int(rpc_code));
    body.insert(
        "status".to_owned(),
        JsonValue::String(rpc_status.to_owned()),
    );
    body.insert(
        "message".to_owned(),
        JsonValue::String(err.message().to_owned()),
    );
    body.insert(
        "details".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(info)]),
    );
    json_response(
        http_status,
        A2A_CONTENT_TYPE,
        JsonValue::Object(body).to_jcs_string().into_bytes(),
    )
}

fn jsonrpc_ok(id: &JsonValue, result: JsonValue) -> HttpExchangeResponse {
    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".to_owned(), JsonValue::String("2.0".to_owned()));
    obj.insert("id".to_owned(), id.clone());
    obj.insert("result".to_owned(), result);
    json_response(
        200,
        "application/json",
        JsonValue::Object(obj).to_jcs_string().into_bytes(),
    )
}

fn jsonrpc_err(id: &JsonValue, err: &GapError) -> HttpExchangeResponse {
    let code = match err.code() {
        ErrorCode::ParseError => -32700_i64,
        ErrorCode::ValidationError | ErrorCode::TypeMismatch => -32602_i64,
        ErrorCode::UnsupportedFeature => -32601_i64,
        ErrorCode::TaskNotFound => -32001_i64,
        ErrorCode::LoopDetected | ErrorCode::HopLimit => -32020_i64,
        _ => -32000_i64,
    };
    let mut data = BTreeMap::new();
    data.insert(
        "gapCode".to_owned(),
        JsonValue::String(err.code().to_string()),
    );
    let mut error_obj = BTreeMap::new();
    error_obj.insert("code".to_owned(), JsonValue::Int(code));
    error_obj.insert(
        "message".to_owned(),
        JsonValue::String(err.message().to_owned()),
    );
    error_obj.insert("data".to_owned(), JsonValue::Object(data));

    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".to_owned(), JsonValue::String("2.0".to_owned()));
    obj.insert("id".to_owned(), id.clone());
    obj.insert("error".to_owned(), JsonValue::Object(error_obj));
    json_response(
        200,
        "application/json",
        JsonValue::Object(obj).to_jcs_string().into_bytes(),
    )
}
