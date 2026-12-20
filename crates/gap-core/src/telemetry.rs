//! Structured `tracing` subscriber setup and optional OpenTelemetry (`otel` feature) layer
//! (`spec/08-operations.md` §§2–4, `OPS-010`, `OPS-011`, `OPS-020`, `RUN-090`, `SEC-041`, `INV-15`).

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;

use tracing::{Metadata, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

use crate::config::TelemetryConfig;
use crate::error::{ErrorCode, GapError, GapResult};
use crate::ids::TenantId;
use crate::secret::REDACTED_MARKER;

/// Sensitive telemetry field/attribute key names whose values are unconditionally masked
/// (`SEC-041`, `ADR-034`, `INV-15`).
const SENSITIVE_TELEMETRY_KEYS: &[&str] = &[
    "proxy-authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-api-key",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "bearer_token",
    "client_secret",
    "private_key",
    "secret_key",
    "password",
    "passwd",
    "secret",
    "token",
];

fn is_sensitive_telemetry_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_TELEMETRY_KEYS
        .iter()
        .any(|&cand| lower == cand || lower.ends_with(cand))
}

/// L0 abstraction for scrubbing secrets from text emitted to telemetry sinks (`SEC-041`, `INV-15`).
///
/// Higher layers (such as `gap_sec::vault::Redactor`) implement this trait so `gap-core` can
/// enforce redaction on `tracing` writers and OpenTelemetry span processors without inverting
/// crate layering.
pub trait TextRedactor: Send + Sync {
    /// Returns a copy of `input` with all secret material scrubbed.
    fn redact_text(&self, input: &str) -> String;
}

/// Pass-through [`TextRedactor`] performing no text mutation (used for backward-compatible callers).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTextRedactor;

impl TextRedactor for NoopTextRedactor {
    fn redact_text(&self, input: &str) -> String {
        input.to_owned()
    }
}

fn mask_sensitive_json_value(value: &mut serde_json::Value, redactor: &dyn TextRedactor) {
    match value {
        serde_json::Value::Null => {}
        serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {
            *value = serde_json::Value::String(REDACTED_MARKER.to_owned());
        }
        serde_json::Value::Array(items) => {
            for item in items {
                mask_sensitive_json_value(item, redactor);
            }
        }
        serde_json::Value::Object(map) => {
            let entries: Vec<(String, serde_json::Value)> =
                std::mem::take(map).into_iter().collect();
            for (k, mut v) in entries {
                let scrubbed_key = redactor.redact_text(&k);
                mask_sensitive_json_value(&mut v, redactor);
                map.insert(scrubbed_key, v);
            }
        }
    }
}

fn redact_json_value(value: &mut serde_json::Value, redactor: &dyn TextRedactor) {
    match value {
        serde_json::Value::String(s) => {
            let scrubbed = redactor.redact_text(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, redactor);
            }
        }
        serde_json::Value::Object(map) => {
            let entries: Vec<(String, serde_json::Value)> =
                std::mem::take(map).into_iter().collect();
            for (k, mut v) in entries {
                let scrubbed_key = redactor.redact_text(&k);
                if is_sensitive_telemetry_key(&k) {
                    mask_sensitive_json_value(&mut v, redactor);
                } else {
                    redact_json_value(&mut v, redactor);
                }
                map.insert(scrubbed_key, v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn redact_log_segment(segment: &str, redactor: &dyn TextRedactor) -> String {
    let trimmed_newline = segment.strip_suffix('\n');
    let has_newline = trimmed_newline.is_some();
    let body = trimmed_newline.unwrap_or(segment);
    let trimmed_cr = body.strip_suffix('\r');
    let has_cr = trimmed_cr.is_some();
    let core = trimmed_cr.unwrap_or(body);

    let scrubbed_core = if core.starts_with('{') && core.ends_with('}') {
        match serde_json::from_str::<serde_json::Value>(core) {
            Ok(mut val) => {
                redact_json_value(&mut val, redactor);
                serde_json::to_string(&val).unwrap_or_else(|_| redactor.redact_text(core))
            }
            Err(_) => {
                // Handle multi-line NDJSON streams while preserving full-event scrubbing for
                // compact multi-line payloads (such as multi-line PEM private keys).
                let lines: Vec<&str> = core.split('\n').collect();
                if lines.len() > 1
                    && lines.iter().all(|line| {
                        let l = line.trim_end_matches('\r');
                        l.is_empty()
                            || (l.starts_with('{')
                                && l.ends_with('}')
                                && serde_json::from_str::<serde_json::Value>(l).is_ok())
                    })
                {
                    lines
                        .into_iter()
                        .map(|line| {
                            let l = line.trim_end_matches('\r');
                            if l.is_empty() {
                                String::new()
                            } else if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(l)
                            {
                                redact_json_value(&mut val, redactor);
                                serde_json::to_string(&val)
                                    .unwrap_or_else(|_| redactor.redact_text(l))
                            } else {
                                redactor.redact_text(l)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    redactor.redact_text(core)
                }
            }
        }
    } else {
        redactor.redact_text(core)
    };

    let mut out = scrubbed_core;
    if has_cr {
        out.push('\r');
    }
    if has_newline {
        out.push('\n');
    }
    out
}

/// [`MakeWriter`] wrapper that buffers each formatted log event/line and scrubs it through
/// [`TextRedactor`] before forwarding to `W`, preserving JSON and compact log framing
/// (`SEC-041`, `ADR-034`, `INV-15`).
#[derive(Clone)]
pub struct RedactingMakeWriter<W> {
    inner: W,
    redactor: Arc<dyn TextRedactor>,
}

impl<W> RedactingMakeWriter<W> {
    /// Wraps `inner` so every written log line is scrubbed through `redactor`.
    #[must_use]
    pub fn new(inner: W, redactor: Arc<dyn TextRedactor>) -> Self {
        Self { inner, redactor }
    }

    /// Borrows the underlying writer factory.
    #[must_use]
    pub const fn inner(&self) -> &W {
        &self.inner
    }
}

impl<W: fmt::Debug> fmt::Debug for RedactingMakeWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactingMakeWriter")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

/// Per-event [`io::Write`] guard returned by [`RedactingMakeWriter`] (`SEC-041`, `INV-15`).
pub struct RedactingWriter<W: Write> {
    inner: W,
    redactor: Arc<dyn TextRedactor>,
    buf: Vec<u8>,
}

impl<W: Write> RedactingWriter<W> {
    fn flush_buffer(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let event_bytes = std::mem::take(&mut self.buf);
            let text = String::from_utf8_lossy(&event_bytes);
            let scrubbed = redact_log_segment(&text, self.redactor.as_ref());
            self.inner.write_all(scrubbed.as_bytes())?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Buffer the entire formatted event until `flush()` or `Drop` so multi-line secrets
        // (such as PEM private key blocks in compact logs) are scrubbed atomically (`SEC-041`).
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buffer()?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush_buffer();
    }
}

impl<'a, W> MakeWriter<'a> for RedactingMakeWriter<W>
where
    W: MakeWriter<'a>,
{
    type Writer = RedactingWriter<W::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer(),
            redactor: Arc::clone(&self.redactor),
            buf: Vec::new(),
        }
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer_for(meta),
            redactor: Arc::clone(&self.redactor),
            buf: Vec::new(),
        }
    }
}

/// OpenTelemetry [`opentelemetry_sdk::trace::SpanProcessor`] wrapper that scrubs span names,
/// attributes (masking sensitive keys and redacting string values), event names/attributes,
/// link attributes, and error status descriptions through [`TextRedactor`] before export
/// (`SEC-041`, `ADR-034`, `INV-15`).
#[cfg(feature = "otel")]
pub struct RedactingSpanProcessor<P> {
    inner: P,
    redactor: Arc<dyn TextRedactor>,
}

#[cfg(feature = "otel")]
impl<P> RedactingSpanProcessor<P> {
    /// Wraps `inner` so every ended span is scrubbed through `redactor` prior to export.
    #[must_use]
    pub fn new(inner: P, redactor: Arc<dyn TextRedactor>) -> Self {
        Self { inner, redactor }
    }
}

#[cfg(feature = "otel")]
impl<P: fmt::Debug> fmt::Debug for RedactingSpanProcessor<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactingSpanProcessor")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "otel")]
fn redact_otel_key_value(kv: &mut opentelemetry::KeyValue, redactor: &dyn TextRedactor) {
    use opentelemetry::{Array, Value};

    if is_sensitive_telemetry_key(kv.key.as_str()) {
        match &mut kv.value {
            Value::Array(Array::String(items)) => {
                for item in items {
                    *item = REDACTED_MARKER.into();
                }
            }
            Value::Bool(_) | Value::I64(_) | Value::F64(_) | Value::String(_) | Value::Array(_) => {
                kv.value = Value::String(REDACTED_MARKER.into());
            }
            _ => {
                kv.value = Value::String(REDACTED_MARKER.into());
            }
        }
        return;
    }

    match &mut kv.value {
        Value::String(sv) => {
            let scrubbed = redactor.redact_text(sv.as_ref());
            if scrubbed != sv.as_ref() {
                *sv = scrubbed.into();
            }
        }
        Value::Array(Array::String(items)) => {
            for item in items {
                let scrubbed = redactor.redact_text(item.as_ref());
                if scrubbed != item.as_ref() {
                    *item = scrubbed.into();
                }
            }
        }
        _ => {}
    }
}

#[cfg(feature = "otel")]
impl<P: opentelemetry_sdk::trace::SpanProcessor> opentelemetry_sdk::trace::SpanProcessor
    for RedactingSpanProcessor<P>
{
    fn on_start(&self, span: &mut opentelemetry_sdk::trace::Span, cx: &opentelemetry::Context) {
        self.inner.on_start(span, cx);
    }

    fn on_end(&self, mut span: opentelemetry_sdk::trace::SpanData) {
        use std::borrow::Cow;

        let scrubbed_name = self.redactor.redact_text(span.name.as_ref());
        if scrubbed_name != span.name.as_ref() {
            span.name = Cow::Owned(scrubbed_name);
        }

        for kv in &mut span.attributes {
            redact_otel_key_value(kv, self.redactor.as_ref());
        }

        for event in &mut span.events.events {
            let scrubbed_ev_name = self.redactor.redact_text(event.name.as_ref());
            if scrubbed_ev_name != event.name.as_ref() {
                event.name = Cow::Owned(scrubbed_ev_name);
            }
            for kv in &mut event.attributes {
                redact_otel_key_value(kv, self.redactor.as_ref());
            }
        }

        for link in &mut span.links.links {
            for kv in &mut link.attributes {
                redact_otel_key_value(kv, self.redactor.as_ref());
            }
        }

        if let opentelemetry::trace::Status::Error { description } = &mut span.status {
            let scrubbed_desc = self.redactor.redact_text(description.as_ref());
            if scrubbed_desc != description.as_ref() {
                *description = Cow::Owned(scrubbed_desc);
            }
        }

        self.inner.on_end(span);
    }

    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &opentelemetry_sdk::Resource) {
        self.inner.set_resource(resource);
    }
}

/// Normative root request span name (`spec/08-operations.md` §2).
pub const SPAN_REQUEST: &str = "gap.request";
/// Normative authentication span name (`spec/08-operations.md` §2).
pub const SPAN_GATEWAY_AUTHN: &str = "gap.gateway.authn";
/// Normative GAP-QL parse/validation span name (`spec/08-operations.md` §2).
pub const SPAN_OPERATION_VALIDATE: &str = "gap.operation.validate";
/// Normative Cedar authorization span name (`spec/08-operations.md` §2).
pub const SPAN_AUTHZ: &str = "gap.authz";
/// Normative query planning span name (`spec/08-operations.md` §2).
pub const SPAN_PLAN: &str = "gap.plan";
/// Normative query execution span name (`spec/08-operations.md` §2).
pub const SPAN_EXEC: &str = "gap.exec";
/// Normative branch fetch span name (`spec/08-operations.md` §2).
pub const SPAN_EXEC_FETCH: &str = "gap.exec.fetch";
/// Normative cross-branch join span name (`spec/08-operations.md` §2).
pub const SPAN_EXEC_JOIN: &str = "gap.exec.join";
/// Normative downstream NGC connector call span name (`spec/08-operations.md` §2).
pub const SPAN_CONNECTOR_CALL: &str = "gap.connector.call";
/// Normative response assembly span name (`spec/08-operations.md` §2).
pub const SPAN_ASSEMBLE: &str = "gap.assemble";
/// Normative progressive-disclosure discovery span name (`spec/08-operations.md` §2).
pub const SPAN_DISCOVERY_RESOLVE: &str = "gap.discovery.resolve";
/// Normative snapshot publish span name (`spec/08-operations.md` §2).
pub const SPAN_SNAPSHOT_PUBLISH: &str = "gap.snapshot.publish";

/// Number of bounded tenant hash buckets for metric/log labels (`OPS-020`).
pub const TENANT_BUCKET_COUNT: u8 = 16;

/// Hashes `tenant` deterministically into `0..16` (`OPS-020`) so telemetry labels stay bounded
/// without exposing raw tenant slugs in high-cardinality sinks.
#[must_use]
pub fn tenant_bucket(tenant: &TenantId) -> u8 {
    // 64-bit FNV-1a (deterministic across runs and platforms).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in tenant.as_str().as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash % u64::from(TENANT_BUCKET_COUNT)) as u8
}

/// Lifecycle guard that flushes and shuts down OpenTelemetry span processors on drop or explicit
/// [`TelemetryGuard::shutdown`] (`RUN-090`).
#[derive(Debug, Default)]
pub struct TelemetryGuard {
    #[cfg(feature = "otel")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl TelemetryGuard {
    /// Returns `true` when an OpenTelemetry `SdkTracerProvider` is active on this guard.
    #[must_use]
    pub const fn has_otel_provider(&self) -> bool {
        #[cfg(feature = "otel")]
        {
            self.provider.is_some()
        }
        #[cfg(not(feature = "otel"))]
        {
            false
        }
    }

    /// Explicitly flushes and shuts down any active OpenTelemetry tracer provider (`RUN-090`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if flushing or shutting down the OpenTelemetry SDK fails.
    pub fn shutdown(&mut self) -> GapResult<()> {
        #[cfg(feature = "otel")]
        if let Some(provider) = self.provider.take() {
            let _ = provider.force_flush();
            provider.shutdown().map_err(|e| {
                GapError::new(ErrorCode::Internal, format!("otel shutdown failed: {e}"))
            })?;
        }
        Ok(())
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Parses and validates `config.log_level` as a `tracing_subscriber::EnvFilter` and verifies
/// `head_sample_ratio` (`OPS-010`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `log_level` or `head_sample_ratio` is invalid.
pub fn parse_env_filter(config: &TelemetryConfig) -> GapResult<EnvFilter> {
    if !(0.0..=1.0).contains(&config.head_sample_ratio) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "telemetry.head_sample_ratio must lie within 0.0..=1.0",
        ));
    }
    EnvFilter::try_new(&config.log_level).map_err(|e| {
        GapError::new(
            ErrorCode::ValidationError,
            format!("invalid telemetry.log_level `{}`: {e}", config.log_level),
        )
    })
}

#[cfg(feature = "otel")]
fn validate_otlp_endpoint(endpoint: &str) -> GapResult<()> {
    let rest = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "telemetry.otlp_endpoint must start with http:// or https://",
            )
        })?;
    if endpoint
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "telemetry.otlp_endpoint must not contain whitespace or control characters",
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "telemetry.otlp_endpoint must not contain embedded credentials (`@`)",
        ));
    }
    let host = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "telemetry.otlp_endpoint must include a non-empty host",
        ));
    }
    Ok(())
}

/// Builds an [`opentelemetry_sdk::trace::SdkTracerProvider`] around a caller-injected
/// [`opentelemetry_sdk::trace::SpanExporter`] wrapped in [`RedactingSpanProcessor`] and
/// `BatchSpanProcessor` (`--features otel`, `OPS-010`, `SEC-041`, `ADR-034`, `INV-15`).
///
/// Allows L5 embedders or custom transports to supply an exporter/channel seam directly
/// without coupling `gap-core` (`L0`) to `gap-net` (`L2`, `ARC-001`, `KI-M8-01`).
///
/// # Errors
///
/// Returns [`GapError`] if tracer configuration is invalid.
#[cfg(feature = "otel")]
pub fn build_sdk_provider_from_exporter_with_redactor<E>(
    config: &TelemetryConfig,
    exporter: E,
    redactor: Arc<dyn TextRedactor>,
) -> GapResult<opentelemetry_sdk::trace::SdkTracerProvider>
where
    E: opentelemetry_sdk::trace::SpanExporter + 'static,
{
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::{BatchSpanProcessor, Sampler, SdkTracerProvider};

    let resource = Resource::builder()
        .with_service_name(config.service_name.clone())
        .build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
        config.head_sample_ratio,
    )));
    let batch = BatchSpanProcessor::builder(exporter).build();

    Ok(SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler)
        .with_span_processor(RedactingSpanProcessor::new(batch, redactor))
        .build())
}

#[cfg(feature = "otel")]
fn build_sdk_provider_from_otlp_with_redactor(
    config: &TelemetryConfig,
    endpoint: &str,
    redactor: Arc<dyn TextRedactor>,
) -> GapResult<opentelemetry_sdk::trace::SdkTracerProvider> {
    use opentelemetry_otlp::WithExportConfig as _;

    // Validate URI scheme, authority, and absence of embedded credentials before tonic builds an endpoint.
    validate_otlp_endpoint(endpoint)?;

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint.to_owned())
        .build()
        .map_err(|e| {
            GapError::new(
                ErrorCode::ValidationError,
                format!("failed to build OTLP gRPC span exporter: {e}"),
            )
        })?;

    build_sdk_provider_from_exporter_with_redactor(config, exporter, redactor)
}

/// Builds a boxed [`Subscriber`] writing formatted logs (`JSON` or compact) to `make_writer`.
///
/// For production sinks that must scrub arbitrary registered secrets and pattern-matched
/// credentials (`SEC-041`, `ADR-034`, `INV-15`), prefer [`build_subscriber_with_redacting_writer`].
///
/// # Errors
///
/// Returns [`GapError`] if filter directives, sampling ratio, or OTLP endpoint settings are invalid.
pub fn build_subscriber_with_writer<W>(
    config: &TelemetryConfig,
    make_writer: W,
) -> GapResult<(Box<dyn Subscriber + Send + Sync>, TelemetryGuard)>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    build_subscriber_with_redacting_writer(config, make_writer, Arc::new(NoopTextRedactor))
}

/// Builds a boxed [`Subscriber`] writing formatted logs (`JSON` or compact) through
/// [`RedactingMakeWriter`] and (under `--features otel`) `RedactingSpanProcessor`
/// (`OPS-010`, `OPS-011`, `SEC-041`, `ADR-034`, `INV-15`).
///
/// - Without `--features otel`: configures `EnvFilter` + `tracing_subscriber::fmt` (`JSON` when
///   `config.log_json == true`, compact otherwise) wrapped in [`RedactingMakeWriter`]. If
///   `config.otlp_endpoint` is set while `otel` is compiled out, returns
///   [`ErrorCode::UnsupportedFeature`] so operators know OTel was not compiled in.
/// - With `--features otel`: additionally attaches `tracing_opentelemetry::layer()` backed by an
///   OTLP gRPC exporter wrapped in `RedactingSpanProcessor` whenever `config.otlp_endpoint` is
///   `Some(...)`.
///
/// # Errors
///
/// Returns [`GapError`] if filter directives, sampling ratio, or OTLP endpoint settings are invalid.
pub fn build_subscriber_with_redacting_writer<W>(
    config: &TelemetryConfig,
    make_writer: W,
    redactor: Arc<dyn TextRedactor>,
) -> GapResult<(Box<dyn Subscriber + Send + Sync>, TelemetryGuard)>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let env_filter = parse_env_filter(config)?;
    let writer = RedactingMakeWriter::new(make_writer, Arc::clone(&redactor));

    #[cfg(not(feature = "otel"))]
    {
        if config.otlp_endpoint.is_some() {
            return Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                "telemetry.otlp_endpoint is set, but gap-core was built without the `otel` feature",
            ));
        }
        let base = tracing_subscriber::registry().with(env_filter);
        let subscriber: Box<dyn Subscriber + Send + Sync> = if config.log_json {
            Box::new(
                base.with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_current_span(true)
                        .with_writer(writer),
                ),
            )
        } else {
            Box::new(
                base.with(
                    tracing_subscriber::fmt::layer()
                        .compact()
                        .with_writer(writer),
                ),
            )
        };
        Ok((subscriber, TelemetryGuard::default()))
    }

    #[cfg(feature = "otel")]
    {
        use opentelemetry::trace::TracerProvider as _;

        let provider = match config.otlp_endpoint.as_deref() {
            Some(endpoint) => Some(build_sdk_provider_from_otlp_with_redactor(
                config,
                endpoint,
                Arc::clone(&redactor),
            )?),
            None => None,
        };
        let otel_layer = provider
            .as_ref()
            .map(|p| tracing_opentelemetry::layer().with_tracer(p.tracer("gap-core")));

        let base = tracing_subscriber::registry()
            .with(otel_layer)
            .with(env_filter);
        let subscriber: Box<dyn Subscriber + Send + Sync> = if config.log_json {
            Box::new(
                base.with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_current_span(true)
                        .with_writer(writer),
                ),
            )
        } else {
            Box::new(
                base.with(
                    tracing_subscriber::fmt::layer()
                        .compact()
                        .with_writer(writer),
                ),
            )
        };
        Ok((subscriber, TelemetryGuard { provider }))
    }
}

/// Builds a boxed [`Subscriber`] wired to a caller-supplied OpenTelemetry
/// [`opentelemetry_sdk::trace::SpanExporter`] using `SimpleSpanProcessor` (`--features otel`).
///
/// For production sinks requiring full secret scrubbing (`SEC-041`), use
/// [`build_subscriber_with_redacting_span_exporter`].
///
/// # Errors
///
/// Returns [`GapError`] if `config` filter or sampling parameters are invalid.
#[cfg(feature = "otel")]
pub fn build_subscriber_with_span_exporter<W, E>(
    config: &TelemetryConfig,
    make_writer: W,
    exporter: E,
) -> GapResult<(Box<dyn Subscriber + Send + Sync>, TelemetryGuard)>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    E: opentelemetry_sdk::trace::SpanExporter + 'static,
{
    build_subscriber_with_redacting_span_exporter(
        config,
        make_writer,
        exporter,
        Arc::new(NoopTextRedactor),
    )
}

/// Builds a boxed [`Subscriber`] wired to a caller-supplied OpenTelemetry
/// [`opentelemetry_sdk::trace::SpanExporter`] wrapped in [`RedactingSpanProcessor`] and
/// [`RedactingMakeWriter`] (`--features otel`, `SEC-041`, `ADR-034`, `INV-15`).
///
/// # Errors
///
/// Returns [`GapError`] if `config` filter or sampling parameters are invalid.
#[cfg(feature = "otel")]
pub fn build_subscriber_with_redacting_span_exporter<W, E>(
    config: &TelemetryConfig,
    make_writer: W,
    exporter: E,
    redactor: Arc<dyn TextRedactor>,
) -> GapResult<(Box<dyn Subscriber + Send + Sync>, TelemetryGuard)>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    E: opentelemetry_sdk::trace::SpanExporter + 'static,
{
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_sdk::Resource;
    use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider, SimpleSpanProcessor};

    let env_filter = parse_env_filter(config)?;
    let writer = RedactingMakeWriter::new(make_writer, Arc::clone(&redactor));
    let resource = Resource::builder()
        .with_service_name(config.service_name.clone())
        .build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
        config.head_sample_ratio,
    )));
    let processor = RedactingSpanProcessor::new(SimpleSpanProcessor::new(exporter), redactor);
    let provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler)
        .with_span_processor(processor)
        .build();

    let otel_layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("gap-core"));
    let base = tracing_subscriber::registry()
        .with(otel_layer)
        .with(env_filter);
    let subscriber: Box<dyn Subscriber + Send + Sync> = if config.log_json {
        Box::new(
            base.with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_current_span(true)
                    .with_writer(writer),
            ),
        )
    } else {
        Box::new(
            base.with(
                tracing_subscriber::fmt::layer()
                    .compact()
                    .with_writer(writer),
            ),
        )
    };
    Ok((
        subscriber,
        TelemetryGuard {
            provider: Some(provider),
        },
    ))
}

/// Initializes the process-wide global `tracing` subscriber writing to `stderr`.
///
/// # Errors
///
/// Returns [`GapError`] if configuration is invalid or a global subscriber is already installed.
pub fn init_global_telemetry(config: &TelemetryConfig) -> GapResult<TelemetryGuard> {
    init_global_telemetry_with_redactor(config, Arc::new(NoopTextRedactor))
}

/// Initializes the process-wide global `tracing` subscriber writing redacted logs to `stderr`
/// and redacted OTel spans when `--features otel` is enabled (`SEC-041`, `ADR-034`, `INV-15`).
///
/// # Errors
///
/// Returns [`GapError`] if configuration is invalid or a global subscriber is already installed.
pub fn init_global_telemetry_with_redactor(
    config: &TelemetryConfig,
    redactor: Arc<dyn TextRedactor>,
) -> GapResult<TelemetryGuard> {
    let (subscriber, guard) =
        build_subscriber_with_redacting_writer(config, std::io::stderr, redactor)?;
    tracing::subscriber::set_global_default(subscriber).map_err(|e| {
        GapError::new(
            ErrorCode::Internal,
            format!("global tracing subscriber already set: {e}"),
        )
    })?;
    Ok(guard)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use crate::secret::{REDACTED_MARKER, SecretString};

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn snapshot_string(&self) -> String {
            let bytes = self.0.lock().expect("buffer lock").clone();
            String::from_utf8(bytes).expect("valid utf8 logs")
        }
    }

    struct BufferGuard(Arc<Mutex<Vec<u8>>>);

    impl Write for BufferGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("buffer lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuffer {
        type Writer = BufferGuard;

        fn make_writer(&'a self) -> Self::Writer {
            BufferGuard(Arc::clone(&self.0))
        }
    }

    // spec: OPS-011, OPS-020, INV-15
    #[test]
    fn inv_15_structured_json_logs_redact_secrets_and_bound_tenant_buckets() {
        let canary = "sk-live-canary-log-test-0001";
        let secret = SecretString::new(canary.to_owned());
        let tenant: TenantId = "acme-corp".parse().expect("valid tenant");
        let bucket = tenant_bucket(&tenant);
        assert!(bucket < TENANT_BUCKET_COUNT);
        assert_eq!(bucket, tenant_bucket(&tenant));

        let buf = SharedBuffer::default();
        let cfg = TelemetryConfig {
            log_level: "info".to_owned(),
            log_json: true,
            ..TelemetryConfig::default()
        };
        let (subscriber, mut guard) =
            build_subscriber_with_writer(&cfg, buf.clone()).expect("build subscriber");
        assert!(!guard.has_otel_provider());

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                SPAN_REQUEST,
                gap.generation = 3_u64,
                tenant_bucket = bucket,
                credential = %secret
            );
            let _enter = span.enter();
            tracing::info!(debug_secret = ?secret, "processed request");
            tracing::debug!("filtered debug event");
        });
        guard.shutdown().expect("clean shutdown");

        let output = buf.snapshot_string();
        assert!(output.contains("processed request"));
        assert!(output.contains(REDACTED_MARKER));
        assert!(
            !output.contains(canary),
            "structured JSON log must never contain secret canary (INV-15)"
        );
        assert!(!output.contains("filtered debug event"));

        let bad_cfg = TelemetryConfig {
            log_level: "info,[unclosed".to_owned(),
            ..TelemetryConfig::default()
        };
        assert!(parse_env_filter(&bad_cfg).is_err());
    }

    struct ReplaceCanaryRedactor {
        needle: String,
    }

    impl TextRedactor for ReplaceCanaryRedactor {
        fn redact_text(&self, input: &str) -> String {
            input.replace(&self.needle, REDACTED_MARKER)
        }
    }

    // spec: SEC-041, INV-15
    #[test]
    fn inv_15_redacting_make_writer_scrubs_json_and_compact_logs_preserving_valid_json() {
        let canary = "opaque-secret-canary-json-9911";
        let redactor: Arc<dyn TextRedactor> = Arc::new(ReplaceCanaryRedactor {
            needle: canary.to_owned(),
        });

        // JSON mode preserves parseable JSON per line while scrubbing values and sensitive keys.
        let json_buf = SharedBuffer::default();
        let json_cfg = TelemetryConfig {
            log_level: "info".to_owned(),
            log_json: true,
            ..TelemetryConfig::default()
        };
        let (subscriber, mut guard) = build_subscriber_with_redacting_writer(
            &json_cfg,
            json_buf.clone(),
            Arc::clone(&redactor),
        )
        .expect("build redacting json subscriber");
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                SPAN_REQUEST,
                authorization = "Basic dXNlcjpwYXNz",
                note = canary
            );
            let _enter = span.enter();
            tracing::info!(
                api_key = "inline-key-value",
                detail = format!("failed with {canary}"),
                "log line emitted"
            );
        });
        guard.shutdown().expect("shutdown");

        let json_out = json_buf.snapshot_string();
        assert!(!json_out.contains(canary));
        assert!(!json_out.contains("dXNlcjpwYXNz"));
        assert!(!json_out.contains("inline-key-value"));
        let lines: Vec<&str> = json_out.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(!lines.is_empty());
        for line in lines {
            let parsed: serde_json::Value =
                serde_json::from_str(line).expect("redacted JSON log line must remain valid JSON");
            assert!(parsed.is_object());
        }

        // Compact mode scrubs opaque canary cleanly.
        let compact_buf = SharedBuffer::default();
        let compact_cfg = TelemetryConfig {
            log_level: "info".to_owned(),
            log_json: false,
            ..TelemetryConfig::default()
        };
        let (subscriber, mut guard) =
            build_subscriber_with_redacting_writer(&compact_cfg, compact_buf.clone(), redactor)
                .expect("build redacting compact subscriber");
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(payload = canary, "compact event");
        });
        guard.shutdown().expect("shutdown");

        let compact_out = compact_buf.snapshot_string();
        assert!(compact_out.contains("compact event"));
        assert!(compact_out.contains(REDACTED_MARKER));
        assert!(!compact_out.contains(canary));
    }

    // spec: SEC-041, INV-15
    #[test]
    fn inv_15_redact_json_value_masks_scalars_inside_sensitive_arrays() {
        let redactor = NoopTextRedactor;
        let mut val = serde_json::json!({
            "access_token": ["tok-1", 12345, true, null, ["nested-tok"], {"inner": "nested-val"}],
            "password": {"raw": "hunter2", "count": 2},
            "public": ["keep-me", 7]
        });
        redact_json_value(&mut val, &redactor);
        assert_eq!(
            val["access_token"],
            serde_json::json!([
                REDACTED_MARKER,
                REDACTED_MARKER,
                REDACTED_MARKER,
                null,
                [REDACTED_MARKER],
                {"inner": REDACTED_MARKER}
            ])
        );
        assert_eq!(
            val["password"],
            serde_json::json!({"raw": REDACTED_MARKER, "count": REDACTED_MARKER})
        );
        assert_eq!(val["public"], serde_json::json!(["keep-me", 7]));
    }

    #[cfg(not(feature = "otel"))]
    // spec: OPS-010
    #[test]
    fn otlp_endpoint_without_otel_feature_returns_unsupported_feature() {
        let cfg = TelemetryConfig {
            otlp_endpoint: Some("http://127.0.0.1:4317".to_owned()),
            ..TelemetryConfig::default()
        };
        let res = build_subscriber_with_writer(&cfg, io::sink);
        let err = match res {
            Ok(_) => panic!("expected UnsupportedFeature when otel feature is disabled"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::UnsupportedFeature);
    }

    #[cfg(feature = "otel")]
    mod otel_tests {
        use std::future::{Future, ready};

        use opentelemetry_sdk::error::OTelSdkResult;
        use opentelemetry_sdk::trace::{SpanData, SpanExporter};

        use super::*;

        #[derive(Debug, Clone, Default)]
        struct RecordingExporter {
            spans: Arc<Mutex<Vec<SpanData>>>,
        }

        impl SpanExporter for RecordingExporter {
            fn export(&self, batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> + Send {
                self.spans.lock().expect("spans lock").extend(batch);
                ready(Ok(()))
            }
        }

        // spec: OPS-010, OPS-011, RUN-090, INV-15
        #[test]
        fn inv_15_otel_layer_exports_spans_with_redacted_secrets_and_validates_otlp_uri() {
            let exporter = RecordingExporter::default();
            let buf = SharedBuffer::default();
            let cfg = TelemetryConfig {
                log_level: "info".to_owned(),
                log_json: false,
                service_name: "gap-test-node".to_owned(),
                head_sample_ratio: 1.0,
                ..TelemetryConfig::default()
            };

            let (subscriber, mut guard) =
                build_subscriber_with_span_exporter(&cfg, buf.clone(), exporter.clone())
                    .expect("build otel subscriber");
            assert!(guard.has_otel_provider());

            let canary = "sk-live-otel-span-canary-9999";
            let secret = SecretString::new(canary.to_owned());

            tracing::subscriber::with_default(subscriber, || {
                let span = tracing::info_span!(
                    "gap.request",
                    gap.generation = 11_u64,
                    secret_attr = %secret
                );
                let _enter = span.enter();
                tracing::info!("inside otel span");
            });

            guard.shutdown().expect("otel guard shutdown");
            assert!(!guard.has_otel_provider());

            let recorded = exporter.spans.lock().expect("spans lock");
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].name, "gap.request");
            for kv in &recorded[0].attributes {
                assert!(
                    !kv.value.as_str().contains(canary),
                    "OTel span attribute leaked canary secret (INV-15)"
                );
            }
            drop(recorded);

            // Invalid OTLP gRPC scheme is rejected cleanly with GAP_VALIDATION_ERROR.
            let bad_otlp = TelemetryConfig {
                otlp_endpoint: Some("ftp://127.0.0.1:4317".to_owned()),
                ..TelemetryConfig::default()
            };
            let err = match build_subscriber_with_writer(&bad_otlp, io::sink) {
                Ok(_) => panic!("expected invalid OTLP scheme to fail"),
                Err(e) => e,
            };
            assert_eq!(err.code(), ErrorCode::ValidationError);
        }

        // spec: SEC-041, INV-15
        #[test]
        fn inv_15_redacting_span_processor_scrubs_attributes_events_and_error_status() {
            use opentelemetry::trace::{Span as _, Status, Tracer as _, TracerProvider as _};
            use opentelemetry_sdk::trace::{SdkTracerProvider, SimpleSpanProcessor};

            let exporter = RecordingExporter::default();
            let canary = "opaque-otel-canary-7733";
            let redactor: Arc<dyn TextRedactor> = Arc::new(ReplaceCanaryRedactor {
                needle: canary.to_owned(),
            });

            let processor =
                RedactingSpanProcessor::new(SimpleSpanProcessor::new(exporter.clone()), redactor);
            let provider = SdkTracerProvider::builder()
                .with_span_processor(processor)
                .build();
            let tracer = provider.tracer("gap-core-test");

            let mut span = tracer.start("gap.connector.call");
            span.set_attribute(opentelemetry::KeyValue::new(
                "authorization",
                "Bearer sensitive-header-value",
            ));
            span.set_attribute(opentelemetry::KeyValue::new(
                "detail",
                format!("upstream returned {canary}"),
            ));
            span.add_event(
                format!("event {canary}"),
                vec![
                    opentelemetry::KeyValue::new("password", "raw-pw-123"),
                    opentelemetry::KeyValue::new("message", format!("saw {canary}")),
                ],
            );
            span.set_status(Status::error(format!("failed with {canary}")));
            span.end();

            provider.force_flush().expect("flush");
            provider.shutdown().expect("shutdown");

            let recorded = exporter.spans.lock().expect("spans lock");
            assert_eq!(recorded.len(), 1);
            let sp = &recorded[0];
            for kv in &sp.attributes {
                assert!(
                    !kv.value.as_str().contains(canary),
                    "span attribute leaked canary: {kv:?}"
                );
                assert!(
                    !kv.value.as_str().contains("sensitive-header-value"),
                    "sensitive key attribute leaked value: {kv:?}"
                );
            }
            for ev in &sp.events.events {
                assert!(!ev.name.contains(canary), "event name leaked canary");
                for kv in &ev.attributes {
                    assert!(
                        !kv.value.as_str().contains(canary),
                        "event attr leaked canary: {kv:?}"
                    );
                    assert!(
                        !kv.value.as_str().contains("raw-pw-123"),
                        "event sensitive attr leaked value: {kv:?}"
                    );
                }
            }
            match &sp.status {
                Status::Error { description } => {
                    assert!(!description.contains(canary));
                    assert!(description.contains(REDACTED_MARKER));
                }
                other => panic!("expected Error status, got {other:?}"),
            }
        }

        // spec: OPS-010, SEC-041, INV-15
        #[test]
        fn ops_010_validates_otlp_endpoint_and_supports_injected_exporter_seam() {
            use opentelemetry::KeyValue;
            use opentelemetry::trace::{Span as _, Tracer as _, TracerProvider as _};

            for bad in [
                "ftp://127.0.0.1:4317",
                "http://",
                "https://:4317",
                "http:///v1/traces",
                "http://user:pass@collector.internal:4317",
                "http://collector.internal:4317/with space",
            ] {
                let err = validate_otlp_endpoint(bad)
                    .expect_err(&format!("expected `{bad}` to be rejected"));
                assert_eq!(err.code(), ErrorCode::ValidationError);
            }
            validate_otlp_endpoint("http://127.0.0.1:4317").expect("valid v4");
            validate_otlp_endpoint("https://[::1]:4317/v1").expect("valid v6");

            let exporter = RecordingExporter::default();
            let canary = "injected-exporter-canary-9012";
            let redactor: Arc<dyn TextRedactor> = Arc::new(ReplaceCanaryRedactor {
                needle: canary.to_owned(),
            });
            let cfg = TelemetryConfig {
                head_sample_ratio: 1.0,
                ..TelemetryConfig::default()
            };
            let provider =
                build_sdk_provider_from_exporter_with_redactor(&cfg, exporter.clone(), redactor)
                    .expect("injected exporter provider");
            let tracer = provider.tracer("gap-core-test");
            let mut span = tracer.start("ops_010.injected");
            span.set_attribute(KeyValue::new("authorization", canary));
            span.end();
            let _ = provider.force_flush();
            provider.shutdown().expect("shutdown provider");

            let spans = exporter.spans.lock().expect("spans lock");
            assert_eq!(spans.len(), 1);
            assert!(
                !spans[0]
                    .attributes
                    .iter()
                    .any(|kv| kv.value.as_str().contains(canary)),
                "injected exporter seam must scrub canary via RedactingSpanProcessor (INV-15)"
            );
        }
    }
}
