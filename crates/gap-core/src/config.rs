//! `gap.toml` configuration model, `GAP_*__*` environment overrides, `SecretRef`, and JSON Schema
//! generation (`spec/00-conventions.md` §8, `spec/02-gap-ql.md` §§7–8, `spec/06-runtime.md` §§9–10,
//! `INV-15`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema, schema_for};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use toml::Table;

use crate::filters::MAX_FILTER_BYTES;
pub use crate::hw_profile::{
    DEFAULT_SEMI_JOIN_SELECTIVITY_THRESHOLD, HardwareProfile, VectorQuantMode,
};
use crate::ids::{BranchId, TenantId};
use crate::snapshot::TrustTier;

mod branches;
mod embeddings;
pub use crate::runtime_profile::{
    ExecSectionConfig, FastPathConfig, MicroBatchConfig, RuntimeProfileConfig, RuntimeTopology,
};
pub use crate::transport_mode::{
    ClusterQuotaConfig, HttpServerModeConfig, LocalIpcModeConfig, OfflineLanModeConfig,
    ResponseCacheConfig, TransportModesConfig,
};
pub use branches::{
    A2aBranchSpec, A2aRuntimeProfile, A2aSectionConfig, ApiKeySpec, BranchAuthKind, BranchAuthSpec,
    BranchProtocol, BranchSpec, BrowserBranchSpec, CUA_FORBIDDEN_SCHEMES, CliBranchSpec, CliOpKind,
    CliOperationBranchSpec, CliSideEffectKind, CodeBranchSpec, ComputerBranchSpec,
    ComputerDriverKind, CuaIsolationMode, DEFAULT_CUA_DENIED_APPS,
    DEFAULT_CUA_MAX_ACTIONS_PER_SESSION, DEFAULT_CUA_MAX_SCREENSHOT_BYTES,
    DEFAULT_CUA_SESSION_TIMEOUT_MS, DocsBranchKind, DocsBranchSpec, ExternalGrammarPluginSpec,
    FleetIntrospectionConfig, GraphqlAuthBranchKind, GraphqlAuthBranchSpec, GraphqlBatchKind,
    GraphqlBranchSpec, GrpcBranchSpec, HasuraJwtAlgSpec, LibreOfficeUnoConfigSpec, LspBranchSpec,
    LspServerSpec, MAX_CUA_MAX_ACTIONS_PER_SESSION, MAX_CUA_MAX_SCREENSHOT_BYTES,
    MAX_CUA_SESSION_TIMEOUT_MS, MAX_DOCS_FILE_BYTES, MAX_DOCS_ZIP_RATIO, MAX_LSP_FRAME_BYTES,
    MAX_WASM_GRAMMAR_FUEL, MAX_WASM_GRAMMAR_MEMORY_BYTES, MIN_CUA_SESSION_TIMEOUT_MS,
    MIN_WASM_GRAMMAR_FUEL, MIN_WASM_GRAMMAR_MEMORY_BYTES, McpBranchSpec, McpTransportKind,
    MediaBranchSpec, MediaProviderKind, MediaProviderSpec, NdcBranchSpec, OlapAuthBranchKind,
    OlapAuthBranchSpec, OlapBranchSpec, OlapColumnBranchSpec, OlapEngineKind, OlapScalarBranchKind,
    OlapTableBranchSpec, OpenApiBranchSpec, PeerBranchSpec, PeerTransportKind, RetrievalMode,
    SqlBranchSpec, SqlColumnSpec, SqlColumnTypeKind, SqlDialectKind, SqlOpKind, SqlOperationSpec,
    SurrealAuthBranchKind, SurrealAuthBranchSpec, SurrealBranchSpec, SurrealSqlEndpointModeConfig,
    VectorBackendKind, VectorBranchSpec, WasmGrammarPluginSpec, has_forbidden_cua_scheme,
    validate_branches_and_keys,
};
use branches::{
    PeerTransportFields, has_embedded_userinfo, is_cleartext_http_url, is_http_url,
    is_loopback_url, is_remote_cleartext_cua_url, validate_peer_transport_fields,
};
pub use embeddings::{
    DEFAULT_EMBEDDING_MODEL, EmbeddingAuthHeaderKind, EmbeddingPoolingKind, EmbeddingProviderKind,
    EmbeddingsConfig,
};

/// Prefix for environment variable overrides (`GAP_SERVER__LISTEN=...`).
pub const ENV_OVERRIDE_PREFIX: &str = "GAP_";

/// Configuration parse, override, or range-validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// Failed to read `gap.toml` from disk.
    #[error("failed to read config file `{path}`: {reason}")]
    Io {
        /// File path that failed to load.
        path: String,
        /// Sanitized I/O failure message.
        reason: String,
    },
    /// Invalid TOML syntax or unknown/mistyped key (`#[serde(deny_unknown_fields)]`).
    #[error("invalid configuration document: {0}")]
    Parse(String),
    /// Malformed `GAP_*` environment variable name.
    #[error("invalid environment override variable `{0}`: empty path segment")]
    InvalidEnvKey(String),
    /// Environment override collided with a scalar where a nested table was expected.
    #[error("environment override `{0}` conflicts with a non-table configuration value")]
    EnvPathConflict(String),
    /// Out-of-range limit or security posture violation.
    #[error("configuration validation failed for `{field}`: {reason}")]
    Validation {
        /// Dotted configuration field path.
        field: &'static str,
        /// Violation detail.
        reason: String,
    },
    /// A `[[branches]]` or `[[api_keys]]` entry is invalid; `path` names it (`branches[1].openapi.spec`).
    #[error("invalid configuration entry `{path}`: {reason}")]
    InvalidEntry {
        /// Key path of the offending entry.
        path: String,
        /// Violation detail (never a secret value).
        reason: String,
    },
    /// JSON Schema serialization failed.
    #[error("failed to serialize JSON schema: {0}")]
    Schema(String),
}

/// Error returned when parsing a [`SecretRef`] (`INV-15`, `spec/00-conventions.md` §8).
///
/// Never echoes raw unrecognized input strings so accidentally inlined secrets cannot leak into
/// logs or error messages (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "invalid secret reference ({reason}); expected `secret://<vault>/<name>`, `env://<NAME>`, or `file:///<abs-path>` (inline secrets are forbidden by INV-15)"
)]
pub struct SecretRefError {
    /// Redacted structural failure reason.
    pub reason: &'static str,
}

/// External secret reference (`spec/00-conventions.md` §8, `SEC-040`, `INV-15`).
///
/// Secrets in `gap.toml` are NEVER inlined; they are referenced exclusively via URI schemes:
/// - `secret://<provider>/<name>`
/// - `env://<VAR_NAME>`
/// - `file:///<absolute/path>`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretRef {
    /// Secret stored in a named vault provider (`secret://<provider>/<name>`).
    Vault {
        /// Vault backend slug (e.g. `"vault"`, `"keychain"`, `"kms"`).
        provider: String,
        /// Secret path/name within the provider.
        name: String,
    },
    /// Secret read from an environment variable (`env://<VAR_NAME>`).
    Env {
        /// Environment variable identifier (`[A-Z_][A-Z0-9_]*`).
        var: String,
    },
    /// Secret read from an `0600`-permissioned local file (`file:///<abs-path>`).
    File {
        /// Absolute filesystem path starting with `/`.
        path: String,
    },
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault { provider, name } => write!(f, "secret://{provider}/{name}"),
            Self::Env { var } => write!(f, "env://{var}"),
            Self::File { path } => write!(f, "file://{path}"),
        }
    }
}

impl FromStr for SecretRef {
    type Err = SecretRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty()
            || s.bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(SecretRefError {
                reason: "empty or contains whitespace/control characters",
            });
        }
        if let Some(rest) = s.strip_prefix("secret://") {
            let Some((provider, name)) = rest.split_once('/') else {
                return Err(SecretRefError {
                    reason: "secret:// URI missing `<provider>/<name>` path",
                });
            };
            if provider.is_empty()
                || !provider
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(SecretRefError {
                    reason: "invalid secret:// provider identifier",
                });
            }
            if name.is_empty() || name.starts_with('/') || name.contains("..") {
                return Err(SecretRefError {
                    reason: "invalid secret:// secret name",
                });
            }
            return Ok(Self::Vault {
                provider: provider.to_owned(),
                name: name.to_owned(),
            });
        }
        if let Some(var) = s.strip_prefix("env://") {
            let mut bytes = var.bytes();
            let Some(first) = bytes.next() else {
                return Err(SecretRefError {
                    reason: "env:// URI missing variable name",
                });
            };
            if !(first.is_ascii_uppercase() || first == b'_')
                || !bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(SecretRefError {
                    reason: "env:// variable must match `[A-Z_][A-Z0-9_]*`",
                });
            }
            return Ok(Self::Env {
                var: var.to_owned(),
            });
        }
        if let Some(abs_tail) = s.strip_prefix("file:///") {
            if abs_tail.is_empty() || abs_tail.contains("..") {
                return Err(SecretRefError {
                    reason: "file:/// URI requires a non-empty normalized absolute path",
                });
            }
            return Ok(Self::File {
                path: format!("/{abs_tail}"),
            });
        }
        Err(SecretRefError {
            reason: "unrecognized scheme or inline secret value",
        })
    }
}

impl Serialize for SecretRef {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Cow::<'de, str>::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for SecretRef {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("SecretRef")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^(secret://[A-Za-z0-9._-]+/[^\\s]+|env://[A-Z_][A-Z0-9_]*|file:///[^\\s]+)$",
            "description": "External secret reference (`secret://<vault>/<name>`, `env://<VAR>`, or `file:///<abs-path>`). Inline secrets are forbidden (INV-15)."
        })
    }
}

/// Deployment profile (`OPS-001`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Local development profile (`operation_mode` defaults to `open`, anonymous allowed if enabled).
    Dev,
    /// Production profile (`operation_mode` defaults to `hybrid`, anonymous forbidden, `OPS-001`).
    #[default]
    Prod,
}

/// Gateway document allow-listing mode (`GQL-060`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum OperationMode {
    /// Arbitrary queries and mutations permitted (default in `dev`).
    Open,
    /// Arbitrary read queries permitted; mutations/tasks require persisted operations (default in `prod`).
    Hybrid,
    /// Only registered persisted operations permitted.
    Safelist,
}

/// `[server]` listener and graceful-shutdown settings (`OPS-002`, `OPS-005`, `RUN-090`).
/// Post-quantum TLS 1.3 and HTTP/3 QUIC key-exchange policy (`SEC-112`, `ADR-041`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PqcTlsMode {
    /// Prefer `X25519MLKEM768` (`0x11EC`) hybrid post-quantum key exchange and 256-bit AEADs
    /// while permitting `X25519` fallback for classical-only peers.
    #[default]
    HybridPreferred,
    /// Require `X25519MLKEM768` (`0x11EC`) hybrid post-quantum key exchange and TLS 1.3
    /// 256-bit AEADs only; classical-only peers fail closed.
    StrictPqcOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Primary HTTP/1.1 + HTTP/2 (TCP) GraphQL, SSE, MCP, and A2A bind address (`OPS-002`).
    pub listen: String,
    /// Optional dual-stack HTTP/3 over QUIC (`RFC 9114`, UDP) bind address (`OPS-005`, `ADR-026`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http3_listen: Option<String>,
    /// Separate authenticated `/admin/*` listener (`OPS-002`).
    pub admin_listen: String,
    /// Dedicated gRPC Gateway listener (`OPS-002`).
    pub grpc_listen: String,
    /// Graceful drain window on `SIGTERM` in milliseconds (`RUN-090`, default `30_000`).
    pub shutdown_grace_ms: u64,
    /// Optional TLS certificate reference (`file:///...`, `env://...`, or `secret://...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional TLS private key reference (`file:///...`, `env://...`, or `secret://...`, `INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
    /// Permits ephemeral self-signed TLS 1.3 cert generation strictly in `profile = "dev"` (`OPS-005`).
    #[serde(default)]
    pub tls_self_signed_dev: bool,
    /// Post-quantum hybrid TLS 1.3 / HTTP/3 QUIC key-exchange mode (`SEC-112`, `ADR-041`).
    #[serde(default)]
    pub pqc_tls_mode: PqcTlsMode,
    /// High-throughput runtime topology (`work_stealing` / `thread_per_core`), `TCP_NODELAY`, and
    /// Disruptor wait strategy (`OPS-059`, `OPS-060`, `RUN-101`).
    #[serde(default)]
    pub runtime: RuntimeProfileConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".to_owned(),
            http3_listen: None,
            admin_listen: "127.0.0.1:9090".to_owned(),
            grpc_listen: "127.0.0.1:8081".to_owned(),
            shutdown_grace_ms: 30_000,
            tls_cert_secret: None,
            tls_key_secret: None,
            tls_self_signed_dev: false,
            pqc_tls_mode: PqcTlsMode::HybridPreferred,
            runtime: RuntimeProfileConfig::default(),
        }
    }
}

/// `[gateway]` tenant, operation-mode, facade, and anti-harvesting settings (`ADR-018`, `ADR-043`,
/// `GQL-060`, `GQL-063`, `GQL-064`, `INV-20`, `SEC-083`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayConfig {
    /// Default tenant slug when running single-tenant (`ADR-018`).
    pub default_tenant: TenantId,
    /// Explicit operation mode override; defaults to `open` (`dev`) or `hybrid` (`prod`) (`GQL-060`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_mode: Option<OperationMode>,
    /// Maximum peer-to-peer forwarding hops (`INV-20`, default `4`, range `1..=16`).
    pub max_hops: u8,
    /// Wrap `T2` branch results in `<gap:untrusted>` spotlighting tags (`SEC-083`, default `true`).
    pub facade_spotlight: bool,
    /// Emit schema-neighbor hints (`"Did you mean ...?"`, `didYouMean`, `template`) on GraphQL
    /// syntax/validation errors (`GQL-063`, `GQL-070`). When unset, defaults to `true` in `dev`
    /// and `false` in `prod` to thwart automated Caido/proxy schema harvesting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql_field_suggestions: Option<bool>,
    /// Reject `__schema` and `__type` introspection root fields for callers without `admin:schema`
    /// scope (`GQL-064`, default `false` to preserve `GQL-062` caller-scoped introspection unless
    /// hardened).
    #[serde(default)]
    pub graphql_disable_introspection: bool,
    /// Opt-in Cedar-scoped GraphQL response cache settings (`RUN-097`, `RUN-098`, `RUN-099`).
    #[serde(default)]
    pub response_cache: ResponseCacheConfig,
    /// Cedar-isolated `OperationCache` and pre-parse `ResponseCache` fast-path tuning (`RUN-107`, `RUN-108`).
    #[serde(default)]
    pub fast_path: FastPathConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            default_tenant: TenantId::default_tenant(),
            operation_mode: None,
            max_hops: 4,
            facade_spotlight: true,
            graphql_field_suggestions: None,
            graphql_disable_introspection: false,
            response_cache: ResponseCacheConfig::default(),
            fast_path: FastPathConfig::default(),
        }
    }
}

/// `[limits]` query complexity, depth, size, and deadline caps (`spec/02-gap-ql.md` §8, `OPS-020`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Max selection depth (`1..=32`, default `12`).
    pub max_selection_depth: u32,
    /// Max aliases per document (`1..=500`, default `50`).
    pub max_aliases: u32,
    /// Max root fields (`1..=100`, default `20`).
    pub max_root_fields: u32,
    /// Max planned cost units (`100..=1_000_000`, default `10_000`).
    pub max_cost_units: u32,
    /// Max HTTP/gRPC request body in bytes (`16_384..=16_777_216`, default `1_048_576`).
    pub max_request_body_bytes: u64,
    /// Max serialized response body in bytes (`65_536..=67_108_864`, default `4_194_304`).
    pub max_response_body_bytes: u64,
    /// Default list multiplier when caller omits `first`/`limit` (`1..=1_000`, default `100`).
    pub default_list_size: u32,
    /// Hard cap on `traverse.maxDepth` (`1..=16`, default `16`, `GQL-040`).
    pub traverse_max_depth: u8,
    /// Max variables per document (`1..=1_000`, default `100`).
    pub max_variables: u32,
    /// Max request deadline in milliseconds (`100..=600_000`, default `30_000`).
    pub request_deadline_ms: u64,
    /// Max registered branches for bounded metric cardinality (`1..=10_000`, default `1_000`, `OPS-020`).
    pub max_branches: u32,
    /// Max steps per dataflow pipeline (`1..=64`, default `16`, `FLOW-005`).
    pub max_pipeline_steps: u32,
    /// Max multiplicative fan-out per pipeline step (`1..=10_000`, default `1_000`, `FLOW-005`).
    pub max_pipeline_fanout: u32,
    /// Allow bounded per-key fallback when `max_batch_size == 0` (`false` default, `FLOW-006`).
    pub allow_per_key_fallback: bool,
    /// Horizontal cluster replica quota divisor (`RUN-096`).
    #[serde(default)]
    pub cluster_quota: ClusterQuotaConfig,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_selection_depth: 12,
            max_aliases: 50,
            max_root_fields: 20,
            max_cost_units: 10_000,
            max_request_body_bytes: 1_048_576,
            max_response_body_bytes: 4_194_304,
            default_list_size: 100,
            traverse_max_depth: 16,
            max_variables: 100,
            request_deadline_ms: 30_000,
            max_branches: 1_000,
            max_pipeline_steps: 16,
            max_pipeline_fanout: 1_000,
            allow_per_key_fallback: false,
            cluster_quota: ClusterQuotaConfig::default(),
        }
    }
}

/// `[auth]` OAuth 2.1 / mTLS / API-key settings (`SEC-001`, `SEC-002`, `INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Allow unauthenticated callers (`SEC-002`: permitted ONLY when `profile = "dev"`).
    pub allow_anonymous: bool,
    /// Expected OAuth 2.1 token issuer (`iss`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Expected resource indicator / audience (`aud`, RFC 8707).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Remote JWKS endpoint URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Optional RFC 7662 introspection client secret reference (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introspection_client_secret: Option<SecretRef>,
    /// Allowed JWT clock skew in seconds (`0..=60`, default `60`, `SEC-001`).
    pub clock_skew_secs: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            allow_anonymous: false,
            issuer: None,
            audience: None,
            jwks_uri: None,
            introspection_client_secret: None,
            clock_skew_secs: 60,
        }
    }
}

/// `[security]` Cedar policy, four-eyes approval, and process-sandbox settings (`SEC-020`, `SEC-071`, `RUN-071`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Directory containing `*.cedar` policies and `schema.cedarschema` (`SEC-020`).
    pub policy_dir: String,
    /// Require approver principal != requester principal (`RUN-071`).
    pub four_eyes_approval: bool,
    /// Permit `T1` process connectors when OS sandbox is unavailable (`SEC-071`; `T2` always fails closed).
    pub allow_unsandboxed: bool,
    /// Gateway signing key reference for `ApprovalProof` (`NGC-032`, `INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_signing_key_secret: Option<SecretRef>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            policy_dir: "policies".to_owned(),
            four_eyes_approval: true,
            allow_unsandboxed: false,
            approval_signing_key_secret: None,
        }
    }
}

/// `[storage]` state store, blob store, and bounded blocking-pool settings (`OPS-003`, `ARC-010`, `ARC-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// Local SQLite database path (`OPS-003`).
    pub sqlite_path: String,
    /// Local artifact blob directory (`RUN-086`).
    pub blob_dir: String,
    /// Worker thread count for dedicated CPU/blocking pool (`1..=256`, default `4`, `ARC-010`).
    pub blocking_pool_threads: usize,
    /// Bounded blocking-pool queue capacity (`1..=65_536`, default `128`, `ARC-010`, `ARC-011`).
    pub blocking_queue_capacity: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: ".gap/state.db".to_owned(),
            blob_dir: ".gap/blobs".to_owned(),
            blocking_pool_threads: 4,
            blocking_queue_capacity: 128,
        }
    }
}

/// `[telemetry]` structured logging and OpenTelemetry settings (`OPS-010`, `spec/08-operations.md` §§2, 4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    /// `tracing-subscriber` `EnvFilter` directive string (default `"info"`).
    pub log_level: String,
    /// Emit structured JSON logs (`true` by default, `spec/08-operations.md` §4).
    pub log_json: bool,
    /// OpenTelemetry `service.name` resource attribute.
    pub service_name: String,
    /// Optional OTLP gRPC collector endpoint (e.g. `"http://127.0.0.1:4317"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp_endpoint: Option<String>,
    /// Optional OTLP authorization header secret reference (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp_auth_header_secret: Option<SecretRef>,
    /// Parent-based head sampling ratio (`0.0..=1.0`, default `0.10`, `OPS-010`).
    pub head_sample_ratio: f64,
    /// Slow-request threshold in milliseconds (`OPS-010`, default `500`).
    pub slow_ms: u64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            log_level: "info".to_owned(),
            log_json: true,
            service_name: "gap-server".to_owned(),
            otlp_endpoint: None,
            otlp_auth_header_secret: None,
            head_sample_ratio: 0.10,
            slow_ms: 500,
        }
    }
}

/// Optional System-1 decision model provider configured under `[router]` (`ADR-028`, `ADR-054`, `RTE-047`..`049`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouterProviderConfig {
    /// Default deterministic BM25+HNSW baseline router (`BASELINE_FALLBACK`, `INV-17`).
    #[default]
    Disabled,
    /// Built-in Candle ModernBERT System-1 backend (`LayaCandle`).
    LayaCandle,
    /// ONNX Runtime System-1 backend (`LayaOrt`, requires `--features s1-ort`).
    LayaOrt,
    /// Generic `/v1/systemone` HTTP sidecar (`omni decide --endpoint`).
    HttpSidecar,
    /// `@receptron/laya` ONNX HTTP bridge (`github.com/receptron/laya`).
    ReceptronLaya,
    /// Official `NandhaKishorM/laya` `0.6.0` / `Vega-U` HTTP server (`laya-serve`, `POST /v1/systemone`, `ADR-054`).
    #[serde(
        rename = "laya_serve",
        alias = "laya",
        alias = "laya_v06",
        alias = "laya_vega"
    )]
    LayaServe,
    /// TypeSafe AI `Jev` (`POST /v1/systemone`).
    Jev,
    /// TypeSafe AI `Jev 1.16.0 LTSafe` (`POST /v1/systemone`, defaults to `jev-1.16.0`, `ADR-054`).
    #[serde(rename = "jev_lts", alias = "jev_1_16", alias = "jev_ltsafe")]
    JevLts,
    /// Legacy Google `Gemini Decision 1` (`POST /v1beta/decisions`).
    #[serde(rename = "gemini_decision_1")]
    GeminiDecision1,
    /// Google `Gemini Decisions` v2 (`POST /v1beta/decisions`, defaults to `gemini-decision-2`, `ADR-054`).
    #[serde(rename = "gemini_decisions", alias = "gemini_decision_2")]
    GeminiDecisions,
}

const fn default_true() -> bool {
    true
}

fn default_router_pqc_tls_mode() -> String {
    "hybrid_preferred".to_owned()
}

/// Optional discovery-plane router configuration (`[router]`, `RTE-044`, `RTE-049`, `INV-17`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RouterSectionConfig {
    /// Selected System-1 decision provider (`disabled` by default per `G-S1` / `INV-17`).
    pub provider: RouterProviderConfig,
    /// Optional provider base or full endpoint URL (`http://127.0.0.1:4000` or `https://...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional provider model override (e.g. `jev-1.16.0`, `jev-latest`, `gemini-decision-2`, `gemini-decision-1`, `convaiinnovations/laya`, `vega`, `multilingual`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional secret reference for provider API key (`env://...` or `file://...`, `INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_secret: Option<SecretRef>,
    /// Per-call S1 inference preemption budget in milliseconds (`RTE-044`, default `400`).
    pub timeout_ms: u64,
    /// Optional custom PEM CA certificate bundle secret reference for native `https://` (`INV-15`, `RTE-049`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Load host system root CA certificates when `tls_ca_secret` is omitted (`true` default, `RTE-049`).
    #[serde(default = "default_true")]
    pub use_system_ca_bundle: bool,
    /// Post-quantum TLS 1.3 mode for outbound decision HTTPS (`hybrid_preferred`, `hybrid_strict`, or `classical_only`, `SEC-112`, `RTE-049`).
    #[serde(default = "default_router_pqc_tls_mode")]
    pub pqc_tls_mode: String,
    /// Optional provider-side abstention confidence threshold in `[0.0, 1.0]` (e.g. Laya `0.6.0` `laya-serve` `min_confidence`, `RTE-047`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_confidence: Option<f64>,
    /// Optional provider-side token budget override (`64..=131_072`, e.g. Laya `0.6.0` `laya-serve` `max_len`, `Vega-U` up to `73_728`, `RTE-047`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_len: Option<usize>,
}

impl Default for RouterSectionConfig {
    fn default() -> Self {
        Self {
            provider: RouterProviderConfig::Disabled,
            endpoint: None,
            model: None,
            api_key_secret: None,
            timeout_ms: 400,
            tls_ca_secret: None,
            use_system_ca_bundle: true,
            pqc_tls_mode: default_router_pqc_tls_mode(),
            min_confidence: None,
            max_len: None,
        }
    }
}

/// Optional constrained LLM enricher provider configured under `[ingest.enricher]` (`ING-030`, `ING-036`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnricherProviderKind {
    /// Deterministic no-op `NullEnricher` (default; zero outbound LLM calls).
    #[default]
    Null,
    /// Built-in deterministic heuristic enricher (`HeuristicConstrainedBackend`).
    Heuristic,
    /// OpenAI-compatible `/chat/completions` endpoint (Ollama, `llama.cpp`, `vLLM`, OpenAI, Azure OpenAI).
    OpenaiCompatible,
    /// Anthropic `/v1/messages` endpoint with forced JSON-schema `tool_choice`.
    Anthropic,
}

/// HTTP authentication header format for `openai_compatible` enricher endpoints (`ING-036`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnricherAuthHeaderKind {
    /// Standard `Authorization: Bearer <secret>` header (default).
    #[default]
    Bearer,
    /// Azure OpenAI `api-key: <secret>` header.
    ApiKey,
}

fn default_anthropic_version() -> String {
    "2023-06-01".to_owned()
}

fn default_pqc_tls_mode() -> String {
    "hybrid_preferred".to_owned()
}

/// Optional control-plane LLM enricher settings (`[ingest.enricher]`, `ING-030`..`ING-038`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EnricherSectionConfig {
    /// Selected enricher backend (`null` by default; `ING-030`, `ING-036`).
    pub provider: EnricherProviderKind,
    /// Base or full HTTP(S) endpoint URL (required for `openai_compatible` and `anthropic`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Provider model identifier (required for `openai_compatible` and `anthropic`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// External credential reference for provider authentication (`INV-15`, `SEC-041`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_secret: Option<SecretRef>,
    /// Authentication header format for `openai_compatible` endpoints (`bearer` or `api_key`, `ING-036`).
    pub auth_header: EnricherAuthHeaderKind,
    /// Optional Azure OpenAI `api-version` query parameter for `openai_compatible` endpoints (`ING-036`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub azure_api_version: Option<String>,
    /// `anthropic-version` HTTP header sent to Anthropic `/v1/messages` (default `"2023-06-01"`, `ING-036`).
    pub anthropic_version: String,
    /// Explicit opt-in required before dispatching prompts to `Cloud`-classified endpoints (`false` default, `ING-033`, `ING-037`).
    pub allow_cloud_enrichment: bool,
    /// Scrub secrets, internal hosts/IPs, and sensitive examples prior to cloud prompt dispatch (`true` default, `ING-033`, `SEC-042`).
    pub redact_before_cloud: bool,
    /// Permit cleartext `http://` ONLY for `Local` endpoints (`false` default, `ING-037`).
    pub allow_insecure_http: bool,
    /// Additional loopback/private IPv4 or IPv6 CIDR prefixes treated as `Local` endpoints (`ING-037`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_cidrs: Vec<String>,
    /// Per-call outbound enricher HTTP timeout in milliseconds (`500..=300_000`, default `30_000`, `ING-037`).
    pub timeout_ms: u64,
    /// Maximum retries on malformed/invalid LLM output before falling back to `NullEnricher` (`0..=5`, default `2`, `ING-035`).
    pub max_retries: usize,
    /// Maximum untrusted payload bytes per enricher prompt (`512..=131_072`, default `16_384`, `ING-032`).
    pub max_prompt_bytes: usize,
    /// Maximum outbound enricher HTTP response body in bytes (`4_096..=4_194_304`, default `524_288`, `ING-037`).
    pub max_response_bytes: usize,
    /// Maximum generation token limit requested from the provider (`128..=16_384`, default `2_048`).
    pub max_tokens: u32,
    /// Request JSON object output via `response_format` on `openai_compatible` endpoints (`true` default).
    pub use_response_format: bool,
    /// Extra custom HTTP headers appended to outbound enricher requests (framing and auth headers forbidden).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    /// Optional custom PEM CA certificate bundle secret reference (`INV-15`, `ING-037`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional mTLS client certificate secret reference (`INV-15`, `ING-037`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_cert_secret: Option<SecretRef>,
    /// Optional mTLS client private key secret reference (`INV-15`, `ING-037`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_key_secret: Option<SecretRef>,
    /// Load host system root CA certificates when `tls_ca_secret` is omitted (`true` default, `ING-037`).
    pub use_system_ca_bundle: bool,
    /// Post-quantum TLS 1.3 mode for outbound enricher HTTPS (`hybrid_preferred`, `hybrid_strict`, or `classical_only`, `SEC-112`, `ING-037`).
    pub pqc_tls_mode: String,
}

impl Default for EnricherSectionConfig {
    fn default() -> Self {
        Self {
            provider: EnricherProviderKind::Null,
            endpoint: None,
            model: None,
            api_key_secret: None,
            auth_header: EnricherAuthHeaderKind::Bearer,
            azure_api_version: None,
            anthropic_version: default_anthropic_version(),
            allow_cloud_enrichment: false,
            redact_before_cloud: true,
            allow_insecure_http: false,
            local_cidrs: Vec::new(),
            timeout_ms: 30_000,
            max_retries: 2,
            max_prompt_bytes: 16_384,
            max_response_bytes: 524_288,
            max_tokens: 2_048,
            use_response_format: true,
            extra_headers: BTreeMap::new(),
            tls_ca_secret: None,
            tls_client_cert_secret: None,
            tls_client_key_secret: None,
            use_system_ca_bundle: true,
            pqc_tls_mode: default_pqc_tls_mode(),
        }
    }
}

/// `[ingest]` control-plane schema extraction and enrichment settings (`spec/05-ingestion.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct IngestConfig {
    /// Optional constrained LLM enricher settings (`[ingest.enricher]`, `ING-030`..`ING-038`).
    #[serde(default)]
    pub enricher: EnricherSectionConfig,
}

/// `[audit]` execution receipt, Merkle anchor, and read-sequencing settings (`REC-001`..`REC-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// Allow opt-in W3C VC v2.0 `ExecutionReceipt` emission (`REC-006`, default `true`).
    pub receipts_enabled: bool,
    /// Route read-query receipt sequencing via isolated non-blocking MPSC channel (`REC-007`, default `false`).
    pub sync_read_receipts: bool,
    /// Emit per-tenant HMAC-pseudonymous `auditChainCommitment` (`REC-008`, default `true`).
    pub pseudonymous_chain_id: bool,
    /// Enable `AuditAnchorV2` Merkle root commitments (`REC-004`, default `true`).
    pub anchor_v2_enabled: bool,
    /// Interval between offline Merkle anchor emissions in seconds (`10..=86_400`, default `600`, `SEC-091`).
    pub anchor_interval_secs: u64,
    /// Optional DID / URI issuer identifier for emitted receipts (`REC-001`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Optional verification-method key identifier (`REC-001`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Ed25519 signing key reference for receipt Data Integrity proofs (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_key_secret: Option<SecretRef>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            receipts_enabled: true,
            sync_read_receipts: false,
            pseudonymous_chain_id: true,
            anchor_v2_enabled: true,
            anchor_interval_secs: 600,
            issuer: None,
            key_id: None,
            signing_key_secret: None,
        }
    }
}

/// `[federation.mtls]` SPIFFE / mutual-TLS settings for peer federation (`FED-002`, `FED-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PeerMtlsConfig {
    /// CA certificate bundle secret reference (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_secret: Option<SecretRef>,
    /// Node mTLS certificate secret reference (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_secret: Option<SecretRef>,
    /// Node mTLS private key secret reference (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_secret: Option<SecretRef>,
    /// Require verified client certificates on inbound `NgcPeerService` (`true` default).
    pub require_client_cert: bool,
}

impl Default for PeerMtlsConfig {
    fn default() -> Self {
        Self {
            ca_cert_secret: None,
            cert_secret: None,
            key_secret: None,
            require_client_cert: true,
        }
    }
}

/// `[federation.token_exchange]` RFC 8693 OAuth Token Exchange settings (`FED-008`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TokenExchangeConfig {
    /// OAuth 2.0 token exchange endpoint (`https://...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// OAuth client identifier for RFC 8693 exchange requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth client secret reference (`INV-15`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<SecretRef>,
    /// Default attenuated scopes requested when delegating to peer nodes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_scopes: Vec<String>,
}

/// `[[federation.peers]]` declarative peer node entry (`FED-002`, `FED-005`, `FED-020`..`FED-022`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Unique peer node identifier (`[a-z][a-z0-9_-]{1,62}`).
    pub id: BranchId,
    /// Trust tier (`T2` default per `FED-005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustTier>,
    /// Peer endpoint (`http://`, `https://`, `unix://`, `stdio://`, `exec://`, or `ssh://`).
    pub endpoint: String,
    /// Transport protocol (`grpc`, `http`, `unix`, `stdio`, or `ssh`).
    #[serde(default)]
    pub transport: PeerTransportKind,
    /// RFC 8707 audience/resource indicator for token exchange (`FED-008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_indicator: Option<String>,
    /// Obtain scoped RFC 8693 exchanged token for end-user delegation (`FED-008`).
    #[serde(default)]
    pub needs_end_user_delegation: bool,
    /// Permit cleartext `http://` to a non-loopback host.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Fixed command-line arguments for `stdio` (`FED-021`) or `ssh` (`FED-022`) transports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Pinned `sha256` digest (64 hex characters) of the executable; required for `stdio` (`FED-021`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Idle worker reap TTL in milliseconds (`1_000..=86_400_000`) for `stdio` and `ssh` (`FED-021`, `FED-022`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_ms: Option<u64>,
    /// Optional absolute SSH identity key file path for `ssh` (`FED-022`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity_file: Option<String>,
    /// Optional absolute SSH `UserKnownHostsFile` path for `ssh` (`FED-022`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_known_hosts_file: Option<String>,
}

/// `[federation]` multi-node `NGC-042` supergraph federation settings (`FED-001`..`FED-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FederationConfig {
    /// Enable inbound `NgcPeerService` exposure (`false` default per `FED-002`).
    pub inbound_enabled: bool,
    /// Stable node identifier stamped in `CallContext.trace_path` (`INV-20`, default `"gap-node"`).
    pub node_id: String,
    /// Maximum federation forwarding hops (`1..=16`, default `4`, `FED-009`, `INV-20`).
    pub max_hops: u8,
    /// Mutual-TLS settings for peer-to-peer links (`FED-008`).
    pub mtls: PeerMtlsConfig,
    /// RFC 8693 Token Exchange settings (`FED-008`).
    pub token_exchange: TokenExchangeConfig,
    /// Declared outbound federation peers (`FED-002`, `FED-005`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<PeerConfig>,
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            inbound_enabled: false,
            node_id: "gap-node".to_owned(),
            max_hops: 4,
            mtls: PeerMtlsConfig::default(),
            token_exchange: TokenExchangeConfig::default(),
            peers: Vec::new(),
        }
    }
}

/// Default Bloom false-positive rate for `[engine]` filters (`OPT-007`).
pub const DEFAULT_ENGINE_BLOOM_FPR: f64 = 0.01;

/// Default maximum Bloom semi-join payload size (`256 KiB`, `OPT-007`).
pub const DEFAULT_ENGINE_MAX_BLOOM_BYTES: usize = 262_144;

/// `[engine]` adaptive-engine, probabilistic-filter, and runtime-acceleration settings
/// (`spec/20-adaptive-engine.md`, `ADR-057`..`ADR-059`, `OPT-007`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AdaptiveEngineConfig {
    /// Enable bounded tenant-scoped Bloom semi-join pushdown (`true` default, `OPT-012`).
    pub bloom_semi_join: bool,
    /// Enable dual-window `RotatingNegativeShield` in front of SQLite `IdempotencyStore` (`true` default, `OPT-012`).
    pub idempotency_shield: bool,
    /// Vector quantization strategy mode (`auto` default, `OPT-006`, `OPT-010`).
    pub quantized_vector_mode: VectorQuantMode,
    /// Enable precompiled lock-free Aho-Corasick `Redactor` automaton (`true` default, `OPT-008`).
    pub redactor_automaton: bool,
    /// Enable snapshot-pinned Cedar equivalence-class bitset partial evaluation (`true` default, `OPT-009`).
    pub cedar_bitset_eval: bool,
    /// Enable zero-alloc `SlotPoolRing` buffer recycling (`true` default, `OPT-007`).
    pub slot_pool_ring: bool,
    /// Maximum estimated LHS selectivity eligible for Bloom semi-join pushdown (`0.0..=1.0`, default `0.20`).
    pub semi_join_selectivity_threshold: f64,
    /// Target Bloom filter false-positive probability (`1e-6..=0.5`, default `0.01`).
    pub bloom_fpr: f64,
    /// Hard cap on per-filter Bloom byte budget (`1_024..=4_194_304`, default `262_144`).
    pub max_bloom_bytes: usize,
}

impl Default for AdaptiveEngineConfig {
    fn default() -> Self {
        Self {
            bloom_semi_join: true,
            idempotency_shield: true,
            quantized_vector_mode: VectorQuantMode::Auto,
            redactor_automaton: true,
            cedar_bitset_eval: true,
            slot_pool_ring: true,
            semi_join_selectivity_threshold: DEFAULT_SEMI_JOIN_SELECTIVITY_THRESHOLD,
            bloom_fpr: DEFAULT_ENGINE_BLOOM_FPR,
            max_bloom_bytes: DEFAULT_ENGINE_MAX_BLOOM_BYTES,
        }
    }
}

impl AdaptiveEngineConfig {
    /// Validates `[engine]` thresholds and bounded filter memory budgets (`OPT-007`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any numeric parameter is non-finite or out of range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.semi_join_selectivity_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.semi_join_selectivity_threshold)
        {
            return Err(ConfigError::Validation {
                field: "engine.semi_join_selectivity_threshold",
                reason: "must be a finite float within 0.0..=1.0".to_owned(),
            });
        }
        if !self.bloom_fpr.is_finite() || !(1e-6..=0.5).contains(&self.bloom_fpr) {
            return Err(ConfigError::Validation {
                field: "engine.bloom_fpr",
                reason: "must be a finite float within 1e-6..=0.5".to_owned(),
            });
        }
        check_range(
            "engine.max_bloom_bytes",
            self.max_bloom_bytes,
            1_024,
            MAX_FILTER_BYTES,
        )?;
        Ok(())
    }
}

/// Root `gap.toml` configuration (`spec/00-conventions.md` §8).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GapConfig {
    /// Active deployment profile (`dev` or `prod`).
    pub profile: Profile,
    /// Listener and shutdown configuration.
    pub server: ServerConfig,
    /// Gateway routing, tenant, and facade posture.
    pub gateway: GatewayConfig,
    /// Complexity, depth, payload, and deadline limits.
    pub limits: LimitsConfig,
    /// Authentication settings.
    pub auth: AuthConfig,
    /// Policy, approval, and sandbox settings.
    pub security: SecurityConfig,
    /// Persistence and bounded blocking pool settings.
    pub storage: StorageConfig,
    /// Structured logging and OpenTelemetry settings.
    pub telemetry: TelemetryConfig,
    /// Discovery System-1 decision router configuration (`ADR-028`, `INV-17`).
    pub router: RouterSectionConfig,
    /// Universal local and cloud embedding provider settings (`[embeddings]`, `ADR-045`, `RTE-007`..`RTE-009`, `ING-039`).
    #[serde(default)]
    pub embeddings: EmbeddingsConfig,
    /// Ingestion control-plane and optional LLM enricher configuration (`ING-030`..`ING-038`).
    #[serde(default)]
    pub ingest: IngestConfig,
    /// Multi-node supergraph federation settings (`FED-001`..`FED-012`).
    pub federation: FederationConfig,
    /// Execution receipt and audit anchor settings (`REC-001`..`REC-010`).
    pub audit: AuditConfig,
    /// Multi-mode transport activation settings (`OPS-050`, `FED-020`..`FED-026`).
    #[serde(default)]
    pub transport_modes: TransportModesConfig,
    /// Execution-plane micro-batch coalescing settings (`[exec.micro_batch]`, `OPS-059`, `RUN-105`).
    #[serde(default)]
    pub exec: ExecSectionConfig,
    /// Adaptive-engine, probabilistic-filter, and runtime-acceleration settings (`[engine]`, `OPT-007`).
    #[serde(default)]
    pub engine: AdaptiveEngineConfig,
    /// Dual-tier A2A runtime profiles and opt-in `T0/T1` fleet introspection (`[a2a]`, `PROF-001`..`PROF-008`).
    #[serde(default)]
    pub a2a: A2aSectionConfig,
    /// Branch inventory the gateway is assembled from (`[[branches]]`).
    pub branches: Vec<BranchSpec>,
    /// API keys the gateway accepts, as `blake3` digests (`[[api_keys]]`, `SEC-001`).
    pub api_keys: Vec<ApiKeySpec>,
}

fn is_bool_leaf(path: &[String]) -> bool {
    let seg0 = path.first().map(String::as_str);
    let seg1 = path.get(1).map(String::as_str);
    let seg2 = path.get(2).map(String::as_str);
    if path.len() == 3 {
        return matches!(
            (seg0, seg1, seg2),
            (
                Some("federation"),
                Some("mtls"),
                Some("require_client_cert")
            ) | (
                Some("ingest"),
                Some("enricher"),
                Some(
                    "allow_cloud_enrichment"
                        | "redact_before_cloud"
                        | "allow_insecure_http"
                        | "use_response_format"
                        | "use_system_ca_bundle"
                )
            ) | (
                Some("transport_modes"),
                Some("local_ipc"),
                Some("enabled" | "stdio_enabled")
            ) | (
                Some("transport_modes"),
                Some("offline_lan"),
                Some("enabled" | "require_sas_pairing")
            ) | (
                Some("transport_modes"),
                Some("http_server"),
                Some("enabled")
            ) | (Some("gateway"), Some("response_cache"), Some("enabled"))
                | (Some("server"), Some("runtime"), Some("tcp_nodelay"))
                | (
                    Some("gateway"),
                    Some("fast_path"),
                    Some("operation_cache_enabled" | "pre_parse_response_cache")
                )
                | (Some("exec"), Some("micro_batch"), Some("enabled"))
                | (
                    Some("a2a"),
                    Some("fleet_introspection"),
                    Some("enabled" | "require_mtls_or_ipc")
                )
        );
    }
    matches!(
        (seg0, seg1),
        (Some("server"), Some("tls_self_signed_dev"))
            | (
                Some("gateway"),
                Some(
                    "facade_spotlight"
                        | "graphql_field_suggestions"
                        | "graphql_disable_introspection"
                ),
            )
            | (Some("limits"), Some("allow_per_key_fallback"))
            | (Some("auth"), Some("allow_anonymous"))
            | (
                Some("security"),
                Some("four_eyes_approval" | "allow_unsandboxed")
            )
            | (Some("telemetry"), Some("log_json"))
            | (
                Some("embeddings"),
                Some("normalize_l2" | "allow_cloud_embeddings" | "allow_insecure_http"),
            )
            | (Some("router"), Some("use_system_ca_bundle"))
            | (Some("federation"), Some("inbound_enabled"))
            | (
                Some("audit"),
                Some(
                    "receipts_enabled"
                        | "sync_read_receipts"
                        | "pseudonymous_chain_id"
                        | "anchor_v2_enabled"
                )
            )
            | (
                Some("engine"),
                Some(
                    "bloom_semi_join"
                        | "idempotency_shield"
                        | "redactor_automaton"
                        | "cedar_bitset_eval"
                        | "slot_pool_ring"
                )
            )
    ) && path.len() == 2
}

fn is_int_leaf(path: &[String]) -> bool {
    let seg0 = path.first().map(String::as_str);
    let seg1 = path.get(1).map(String::as_str);
    let seg2 = path.get(2).map(String::as_str);
    if path.len() == 3 {
        return matches!(
            (seg0, seg1, seg2),
            (
                Some("ingest"),
                Some("enricher"),
                Some(
                    "timeout_ms"
                        | "max_retries"
                        | "max_prompt_bytes"
                        | "max_response_bytes"
                        | "max_tokens"
                )
            ) | (
                Some("transport_modes"),
                Some("local_ipc"),
                Some("stdio_idle_ttl_ms")
            ) | (
                Some("gateway"),
                Some("response_cache"),
                Some("max_entries" | "ttl_secs" | "max_entry_bytes")
            ) | (
                Some("limits"),
                Some("cluster_quota"),
                Some("cluster_replicas")
            ) | (
                Some("server"),
                Some("runtime"),
                Some("shards" | "listen_backlog")
            ) | (
                Some("gateway"),
                Some("fast_path"),
                Some("operation_cache_max_entries")
            ) | (
                Some("exec"),
                Some("micro_batch"),
                Some("window_us" | "max_batch" | "ring_capacity")
            ) | (
                Some("a2a"),
                Some("fleet_introspection"),
                Some("max_entries")
            )
        );
    }
    matches!(
        (seg0, seg1),
        (Some("server"), Some("shutdown_grace_ms"))
            | (Some("gateway"), Some("max_hops"))
            | (
                Some("limits"),
                Some(
                    "max_selection_depth"
                        | "max_aliases"
                        | "max_root_fields"
                        | "max_cost_units"
                        | "max_request_body_bytes"
                        | "max_response_body_bytes"
                        | "default_list_size"
                        | "traverse_max_depth"
                        | "max_variables"
                        | "request_deadline_ms"
                        | "max_branches"
                        | "max_pipeline_steps"
                        | "max_pipeline_fanout"
                )
            )
            | (Some("auth"), Some("clock_skew_secs"))
            | (
                Some("storage"),
                Some("blocking_pool_threads" | "blocking_queue_capacity")
            )
            | (Some("telemetry"), Some("slow_ms"))
            | (Some("router"), Some("timeout_ms" | "max_len"))
            | (
                Some("embeddings"),
                Some(
                    "dimension"
                        | "truncate_dimensions"
                        | "timeout_ms"
                        | "discovery_timeout_ms"
                        | "batch_size"
                        | "max_concurrency"
                        | "cache_entries"
                        | "cache_ttl_secs",
                ),
            )
            | (Some("federation"), Some("max_hops"))
            | (Some("audit"), Some("anchor_interval_secs"))
            | (Some("engine"), Some("max_bloom_bytes"))
    ) && path.len() == 2
}

fn is_float_leaf(path: &[String]) -> bool {
    path.len() == 2
        && matches!(
            (path[0].as_str(), path[1].as_str()),
            ("telemetry", "head_sample_ratio")
                | ("router", "min_confidence")
                | ("engine", "semi_join_selectivity_threshold" | "bloom_fpr")
        )
}

fn coerce_env_value(path: &[String], raw: &str) -> toml::Value {
    if is_bool_leaf(path) {
        if let Ok(b) = raw.parse::<bool>() {
            return toml::Value::Boolean(b);
        }
    } else if is_int_leaf(path) {
        if let Ok(n) = raw.parse::<i64>() {
            return toml::Value::Integer(n);
        }
    } else if is_float_leaf(path)
        && let Ok(f) = raw.parse::<f64>()
    {
        return toml::Value::Float(f);
    }
    toml::Value::String(raw.to_owned())
}

pub(crate) fn path_has_parent_dir_or_nul(path: &Path) -> bool {
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return true;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    path.to_string_lossy()
        .split(['/', '\\'])
        .any(|seg| seg == "..")
}

pub(crate) fn str_has_parent_dir_or_nul(raw: &str) -> bool {
    path_has_parent_dir_or_nul(Path::new(raw))
}

fn is_recognized_helper_gap_env(env_key: &str) -> bool {
    matches!(
        env_key,
        "GAP_CONFIG" | "GAP_DRIFT_POLL_INTERVAL_MS" | "GAP_PEER_SUBJECT_ASSERTION"
    ) || env_key.starts_with("GAP_WORKER_")
        || env_key.starts_with("GAP_VAULT_")
}

fn extract_env_secret_refs(toml_str: &str) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let mut rest = toml_str;
    while let Some(pos) = rest.find("env://") {
        let after = &rest[pos + "env://".len()..];
        let mut len = 0usize;
        for (i, b) in after.bytes().enumerate() {
            let ok = if i == 0 {
                b.is_ascii_uppercase() || b == b'_'
            } else {
                b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
            };
            if ok {
                len = i + 1;
            } else {
                break;
            }
        }
        if len > 0 {
            refs.insert(after[..len].to_owned());
        }
        rest = &after[len..];
    }
    refs
}

fn insert_env_override(
    root: &mut Table,
    env_key: &str,
    raw_value: &str,
    referenced_env_vars: &BTreeSet<String>,
) -> Result<(), ConfigError> {
    let Some(stripped) = env_key.strip_prefix(ENV_OVERRIDE_PREFIX) else {
        return Ok(());
    };
    if stripped.is_empty() {
        return Err(ConfigError::InvalidEnvKey(env_key.to_owned()));
    }
    // Only treat `GAP_*__*` nested keys and `GAP_PROFILE` as config overrides; skip recognized
    // runtime helper env vars and variables referenced as `env://<VAR>` in the TOML (`INV-15`),
    // and fail closed on unknown single-underscore `GAP_*` keys.
    if !stripped.contains("__") {
        if stripped.eq_ignore_ascii_case("PROFILE") {
            root.insert(
                "profile".to_owned(),
                toml::Value::String(raw_value.to_owned()),
            );
            return Ok(());
        }
        if is_recognized_helper_gap_env(env_key) || referenced_env_vars.contains(env_key) {
            return Ok(());
        }
        return Err(ConfigError::Parse(format!(
            "unknown environment override variable `{env_key}` (expected `GAP_*__*`, `GAP_PROFILE`, a recognized helper var, or an `env://` reference)"
        )));
    }
    let segments: Vec<String> = stripped
        .split("__")
        .map(|seg| seg.to_ascii_lowercase())
        .collect();
    if segments.iter().any(String::is_empty) {
        return Err(ConfigError::InvalidEnvKey(env_key.to_owned()));
    }

    let mut current = root;
    for seg in &segments[..segments.len() - 1] {
        let entry = current
            .entry(seg.clone())
            .or_insert_with(|| toml::Value::Table(Table::new()));
        let Some(sub_table) = entry.as_table_mut() else {
            return Err(ConfigError::EnvPathConflict(env_key.to_owned()));
        };
        current = sub_table;
    }

    let leaf_value = coerce_env_value(&segments, raw_value);
    if let Some(last) = segments.last() {
        current.insert(last.clone(), leaf_value);
    }
    Ok(())
}

impl GapConfig {
    /// Effective [`OperationMode`] (`GQL-060`: `open` in `dev`, `hybrid` in `prod` when unset).
    #[must_use]
    pub const fn effective_operation_mode(&self) -> OperationMode {
        match self.gateway.operation_mode {
            Some(mode) => mode,
            None => match self.profile {
                Profile::Dev => OperationMode::Open,
                Profile::Prod => OperationMode::Hybrid,
            },
        }
    }

    /// Whether GraphQL validation errors may emit field/argument neighbor suggestions (`GQL-063`:
    /// `true` in `dev`, `false` in `prod` when `[gateway].graphql_field_suggestions` is unset).
    #[must_use]
    pub const fn effective_graphql_field_suggestions(&self) -> bool {
        match self.gateway.graphql_field_suggestions {
            Some(v) => v,
            None => matches!(self.profile, Profile::Dev),
        }
    }

    /// Parses `gap.toml` text without reading process environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on unknown keys, invalid secret references, or out-of-range limits.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, ConfigError> {
        Self::from_toml_and_env(toml_str, std::iter::empty::<(&str, &str)>())
    }

    /// Parses `gap.toml` text and applies `GAP_*__*` environment variable overrides from `env_vars`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on unknown keys in either TOML or `GAP_*__*`, invalid `SecretRef`
    /// values (`INV-15`), or range violations (`spec/02-gap-ql.md` §8).
    pub fn from_toml_and_env<I, K, V>(toml_str: &str, env_vars: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut table: Table = toml_str
            .parse()
            .map_err(|e: toml::de::Error| ConfigError::Parse(e.message().to_owned()))?;
        let referenced_env_vars = extract_env_secret_refs(toml_str);
        for (k, v) in env_vars {
            insert_env_override(&mut table, k.as_ref(), v.as_ref(), &referenced_env_vars)?;
        }
        let cfg = Self::deserialize(table)
            .map_err(|e: toml::de::Error| ConfigError::Parse(e.message().to_owned()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads `path` from disk and applies `GAP_*__*` overrides from [`std::env::vars`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if reading, parsing, overriding, or validating fails.
    pub fn load_from_path_with_process_env(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let p = path.as_ref();
        let text = std::fs::read_to_string(p).map_err(|e| ConfigError::Io {
            path: p.display().to_string(),
            reason: e.to_string(),
        })?;
        Self::from_toml_and_env(&text, std::env::vars())
    }

    /// Validates cross-field invariants and configurable limit ranges (`spec/02-gap-ql.md` §8,
    /// `SEC-001`, `SEC-002`, `INV-20`, `ARC-010`, `OPS-010`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] on the first out-of-range or unsafe setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.profile == Profile::Prod && self.auth.allow_anonymous {
            return Err(ConfigError::Validation {
                field: "auth.allow_anonymous",
                reason: "anonymous access is forbidden when profile = \"prod\" (SEC-002)"
                    .to_owned(),
            });
        }
        if let Some(jwks) = &self.auth.jwks_uri {
            if !is_http_url(jwks) || has_embedded_userinfo(jwks) {
                return Err(ConfigError::Validation {
                    field: "auth.jwks_uri",
                    reason: "must be a valid http:// or https:// URL without embedded credentials or control characters (INV-15)".to_owned(),
                });
            }
            if self.profile == Profile::Prod
                && is_cleartext_http_url(jwks)
                && !is_loopback_url(jwks)
            {
                return Err(ConfigError::Validation {
                    field: "auth.jwks_uri",
                    reason: "non-loopback auth.jwks_uri requires https:// when profile = \"prod\" (SEC-001)".to_owned(),
                });
            }
        }
        if str_has_parent_dir_or_nul(&self.security.policy_dir) {
            return Err(ConfigError::Validation {
                field: "security.policy_dir",
                reason: "policy_dir must not contain `..` path traversal or NUL bytes (SEC-020)"
                    .to_owned(),
            });
        }
        if self.profile == Profile::Prod {
            if self.security.allow_unsandboxed {
                return Err(ConfigError::Validation {
                    field: "security.allow_unsandboxed",
                    reason:
                        "allow_unsandboxed = true is forbidden when profile = \"prod\" (SEC-071)"
                            .to_owned(),
                });
            }
            if !self.security.four_eyes_approval {
                return Err(ConfigError::Validation {
                    field: "security.four_eyes_approval",
                    reason:
                        "four_eyes_approval = false is forbidden when profile = \"prod\" (RUN-071)"
                            .to_owned(),
                });
            }
        }
        if str_has_parent_dir_or_nul(&self.storage.sqlite_path) {
            return Err(ConfigError::Validation {
                field: "storage.sqlite_path",
                reason: "sqlite_path must not contain `..` path traversal or NUL bytes".to_owned(),
            });
        }
        if str_has_parent_dir_or_nul(&self.storage.blob_dir) {
            return Err(ConfigError::Validation {
                field: "storage.blob_dir",
                reason: "blob_dir must not contain `..` path traversal or NUL bytes".to_owned(),
            });
        }
        if let Some(otlp) = &self.telemetry.otlp_endpoint
            && (!is_http_url(otlp) || has_embedded_userinfo(otlp))
        {
            return Err(ConfigError::Validation {
                field: "telemetry.otlp_endpoint",
                reason: "must be a valid http:// or https:// URL without embedded credentials or control characters (OPS-010, INV-15)".to_owned(),
            });
        }
        if let Some(h3_addr) = &self.server.http3_listen
            && h3_addr.trim().is_empty()
        {
            return Err(ConfigError::Validation {
                field: "server.http3_listen",
                reason: "HTTP/3 listen address must not be empty (`OPS-005`)".to_owned(),
            });
        }
        if self.server.tls_cert_secret.is_some() != self.server.tls_key_secret.is_some() {
            return Err(ConfigError::Validation {
                field: "server.tls_cert_secret",
                reason: "`server.tls_cert_secret` and `server.tls_key_secret` must either both be set or both omitted (`INV-15`)"
                    .to_owned(),
            });
        }
        if self.profile == Profile::Prod {
            if self.server.tls_self_signed_dev {
                return Err(ConfigError::Validation {
                    field: "server.tls_self_signed_dev",
                    reason: "ephemeral self-signed TLS certificates are forbidden when profile = \"prod\" (`OPS-005`, `INV-15`)"
                        .to_owned(),
                });
            }
            if self.server.http3_listen.is_some()
                && (self.server.tls_cert_secret.is_none() || self.server.tls_key_secret.is_none())
            {
                return Err(ConfigError::Validation {
                    field: "server.http3_listen",
                    reason: "`server.http3_listen` requires both `server.tls_cert_secret` and `server.tls_key_secret` when profile = \"prod\" (`OPS-005`, `INV-15`)"
                        .to_owned(),
                });
            }
            if self.a2a.fleet_introspection.enabled
                && !self.a2a.fleet_introspection.require_mtls_or_ipc
            {
                return Err(ConfigError::Validation {
                    field: "a2a.fleet_introspection.require_mtls_or_ipc",
                    reason: "`a2a.fleet_introspection.require_mtls_or_ipc = false` is forbidden when `fleet_introspection.enabled = true` and profile = \"prod\" (PROF-005)"
                        .to_owned(),
                });
            }
        }

        validate_branches_and_keys(&self.branches, &self.api_keys)?;
        if self.profile == Profile::Prod {
            for (i, branch) in self.branches.iter().enumerate() {
                if let Some(browser) = &branch.browser
                    && is_remote_cleartext_cua_url(&browser.cdp_endpoint)
                {
                    return Err(ConfigError::InvalidEntry {
                        path: format!("branches[{i}].browser.cdp_endpoint"),
                        reason: "remote cleartext ws:// or http:// cdp_endpoint is forbidden when profile = \"prod\" (CUA-003)".to_owned(),
                    });
                }
                if let Some(computer) = &branch.computer
                    && (computer.isolation == CuaIsolationMode::LocalDesktop
                        || computer.allow_local_desktop)
                {
                    return Err(ConfigError::InvalidEntry {
                        path: format!("branches[{i}].computer.isolation"),
                        reason:
                            "local_desktop isolation is forbidden when profile = \"prod\" (CUA-008)"
                                .to_owned(),
                    });
                }
                if let Some(lsp) = &branch.lsp
                    && lsp.allow_unpinned_dev
                {
                    return Err(ConfigError::InvalidEntry {
                        path: format!("branches[{i}].lsp.allow_unpinned_dev"),
                        reason: "allow_unpinned_dev is forbidden when profile = \"prod\" (LSP-003)"
                            .to_owned(),
                    });
                }
                if let Some(docs) = &branch.docs
                    && docs.libreoffice_bin.is_some()
                    && !docs.libreoffice_sandbox
                {
                    return Err(ConfigError::InvalidEntry {
                        path: format!("branches[{i}].docs.libreoffice_sandbox"),
                        reason: "libreoffice_sandbox = false is forbidden when profile = \"prod\" and libreoffice_bin is set (DOC-005)"
                            .to_owned(),
                    });
                }
            }
        }
        check_range("gateway.max_hops", self.gateway.max_hops, 1, 16)?;
        check_range(
            "limits.max_selection_depth",
            self.limits.max_selection_depth,
            1,
            32,
        )?;
        check_range("limits.max_aliases", self.limits.max_aliases, 1, 500)?;
        check_range(
            "limits.max_root_fields",
            self.limits.max_root_fields,
            1,
            100,
        )?;
        check_range(
            "limits.max_cost_units",
            self.limits.max_cost_units,
            100,
            1_000_000,
        )?;
        check_range(
            "limits.max_request_body_bytes",
            self.limits.max_request_body_bytes,
            16 * 1024,
            16 * 1024 * 1024,
        )?;
        check_range(
            "limits.max_response_body_bytes",
            self.limits.max_response_body_bytes,
            64 * 1024,
            64 * 1024 * 1024,
        )?;
        check_range(
            "limits.default_list_size",
            self.limits.default_list_size,
            1,
            1_000,
        )?;
        check_range(
            "limits.traverse_max_depth",
            self.limits.traverse_max_depth,
            1,
            16,
        )?;
        check_range("limits.max_variables", self.limits.max_variables, 1, 1_000)?;
        check_range(
            "limits.request_deadline_ms",
            self.limits.request_deadline_ms,
            100,
            600_000,
        )?;
        check_range("limits.max_branches", self.limits.max_branches, 1, 10_000)?;
        check_range(
            "limits.max_pipeline_steps",
            self.limits.max_pipeline_steps,
            1,
            64,
        )?;
        check_range(
            "limits.max_pipeline_fanout",
            self.limits.max_pipeline_fanout,
            1,
            10_000,
        )?;
        check_range(
            "audit.anchor_interval_secs",
            self.audit.anchor_interval_secs,
            10,
            86_400,
        )?;
        check_range("federation.max_hops", self.federation.max_hops, 1, 16)?;
        if (self.federation.inbound_enabled || !self.federation.peers.is_empty())
            && self.federation.node_id.trim().is_empty()
        {
            return Err(ConfigError::Validation {
                field: "federation.node_id",
                reason: "federation.node_id must not be empty when federation is configured"
                    .to_owned(),
            });
        }
        if self.federation.mtls.cert_secret.is_some() != self.federation.mtls.key_secret.is_some() {
            return Err(ConfigError::Validation {
                field: "federation.mtls.cert_secret",
                reason: "`federation.mtls.cert_secret` and `federation.mtls.key_secret` must either both be set or both omitted (`INV-15`)"
                    .to_owned(),
            });
        }
        if self.profile == Profile::Prod
            && self.federation.inbound_enabled
            && (self.federation.mtls.cert_secret.is_none()
                || self.federation.mtls.key_secret.is_none()
                || (self.federation.mtls.ca_cert_secret.is_none() && self.auth.jwks_uri.is_none()))
        {
            return Err(ConfigError::Validation {
                field: "federation.inbound_enabled",
                reason: "inbound federation in `prod` requires mTLS certs and either `federation.mtls.ca_cert_secret` or `auth.jwks_uri` (`FED-002`)"
                    .to_owned(),
            });
        }
        if let Some(ep) = &self.federation.token_exchange.endpoint {
            if ep.trim().is_empty() || !is_http_url(ep) || has_embedded_userinfo(ep) {
                return Err(ConfigError::Validation {
                    field: "federation.token_exchange.endpoint",
                    reason:
                        "must be a non-empty http:// or https:// URL without embedded credentials (INV-15)"
                            .to_owned(),
                });
            }
            if self.profile == Profile::Prod && is_cleartext_http_url(ep) && !is_loopback_url(ep) {
                return Err(ConfigError::Validation {
                    field: "federation.token_exchange.endpoint",
                    reason:
                        "non-loopback token_exchange.endpoint requires https:// when profile = \"prod\" (FED-008)"
                            .to_owned(),
                });
            }
        }
        let mut peer_ids = BTreeSet::new();
        for (i, peer) in self.federation.peers.iter().enumerate() {
            let peer_path = format!("federation.peers[{i}]");
            if !peer_ids.insert(peer.id.as_str()) {
                return Err(ConfigError::InvalidEntry {
                    path: format!("{peer_path}.id"),
                    reason: "duplicate peer id".to_owned(),
                });
            }
            validate_peer_transport_fields(
                &peer_path,
                &PeerTransportFields {
                    transport: peer.transport,
                    endpoint: &peer.endpoint,
                    args: &peer.args,
                    sha256: peer.sha256.as_deref(),
                    idle_ttl_ms: peer.idle_ttl_ms,
                    ssh_identity_file: peer.ssh_identity_file.as_deref(),
                    ssh_known_hosts_file: peer.ssh_known_hosts_file.as_deref(),
                    needs_end_user_delegation: peer.needs_end_user_delegation,
                    resource_indicator: peer.resource_indicator.as_deref(),
                    max_in_flight: None,
                    max_batch_size: None,
                    has_tls_ca_secret: false,
                    has_tls_cert_secret: false,
                    has_tls_key_secret: false,
                    pinned_spiffe_id: None,
                },
            )?;
            if matches!(
                peer.transport,
                PeerTransportKind::Grpc | PeerTransportKind::Http
            ) {
                if is_cleartext_http_url(&peer.endpoint) && !peer.allow_insecure {
                    return Err(ConfigError::InvalidEntry {
                        path: format!("{peer_path}.endpoint"),
                        reason:
                            "cleartext http:// peer endpoint requires allow_insecure = true (FED-008)"
                                .to_owned(),
                    });
                }
                if self.profile == Profile::Prod
                    && peer.allow_insecure
                    && !is_loopback_url(&peer.endpoint)
                {
                    return Err(ConfigError::InvalidEntry {
                        path: format!("{peer_path}.allow_insecure"),
                        reason:
                            "allow_insecure = true on non-loopback peer is forbidden when profile = \"prod\" (FED-008)"
                                .to_owned(),
                    });
                }
            }
        }
        check_range("auth.clock_skew_secs", self.auth.clock_skew_secs, 0, 60)?;
        check_range(
            "storage.blocking_pool_threads",
            self.storage.blocking_pool_threads,
            1,
            256,
        )?;
        check_range(
            "storage.blocking_queue_capacity",
            self.storage.blocking_queue_capacity,
            1,
            65_536,
        )?;
        if !(0.0..=1.0).contains(&self.telemetry.head_sample_ratio) {
            return Err(ConfigError::Validation {
                field: "telemetry.head_sample_ratio",
                reason: "must be finite and within 0.0..=1.0 (OPS-010)".to_owned(),
            });
        }
        check_range("router.timeout_ms", self.router.timeout_ms, 10, 10_000)?;
        if let Some(min_confidence) = self.router.min_confidence
            && !(0.0..=1.0).contains(&min_confidence)
        {
            return Err(ConfigError::Validation {
                field: "router.min_confidence",
                reason: "must be finite and within 0.0..=1.0 (`RTE-047`)".to_owned(),
            });
        }
        if let Some(max_len) = self.router.max_len {
            check_range("router.max_len", max_len, 64, 131_072)?;
        }
        let remote_provider = matches!(
            self.router.provider,
            RouterProviderConfig::HttpSidecar
                | RouterProviderConfig::ReceptronLaya
                | RouterProviderConfig::LayaServe
                | RouterProviderConfig::Jev
                | RouterProviderConfig::JevLts
                | RouterProviderConfig::GeminiDecision1
                | RouterProviderConfig::GeminiDecisions
        );
        if let Some(ep) = &self.router.endpoint {
            if !is_http_url(ep) || has_embedded_userinfo(ep) {
                return Err(ConfigError::Validation {
                    field: "router.endpoint",
                    reason: "must be a valid http:// or https:// URL without embedded credentials or control characters (`RTE-049`, `INV-15`)"
                        .to_owned(),
                });
            }
            if self.profile == Profile::Prod && is_cleartext_http_url(ep) && !is_loopback_url(ep) {
                return Err(ConfigError::Validation {
                    field: "router.endpoint",
                    reason: "non-loopback router.endpoint requires https:// when profile = \"prod\" (`RTE-049`)"
                        .to_owned(),
                });
            }
        }
        if remote_provider {
            let empty_ep = self
                .router
                .endpoint
                .as_deref()
                .is_none_or(|e| e.trim().is_empty());
            if empty_ep {
                return Err(ConfigError::Validation {
                    field: "router.endpoint",
                    reason:
                        "remote decision provider requires non-empty `router.endpoint` (`RTE-049`)"
                            .to_owned(),
                });
            }
        }
        if self.profile == Profile::Prod
            && matches!(
                self.router.provider,
                RouterProviderConfig::Jev
                    | RouterProviderConfig::JevLts
                    | RouterProviderConfig::GeminiDecision1
                    | RouterProviderConfig::GeminiDecisions
            )
            && self.router.api_key_secret.is_none()
        {
            return Err(ConfigError::Validation {
                field: "router.api_key_secret",
                reason: "`router.api_key_secret` is required for Jev / Gemini Decisions in `prod` (`RTE-049`, `INV-15`)"
                    .to_owned(),
            });
        }
        if !matches!(
            self.router.pqc_tls_mode.trim(),
            "hybrid_preferred" | "hybrid_strict" | "classical_only"
        ) {
            return Err(ConfigError::Validation {
                field: "router.pqc_tls_mode",
                reason: "must be `hybrid_preferred`, `hybrid_strict`, or `classical_only` (`SEC-112`, `RTE-049`)"
                    .to_owned(),
            });
        }
        validate_enricher_config(&self.ingest.enricher)?;
        embeddings::validate_embeddings_config(&self.embeddings)?;
        self.transport_modes.validate_against_server(&self.server)?;
        self.server.runtime.validate()?;
        self.gateway.response_cache.validate()?;
        self.gateway.fast_path.validate()?;
        self.limits.cluster_quota.validate()?;
        self.exec.micro_batch.validate()?;
        self.engine.validate()?;
        self.a2a.validate()?;
        Ok(())
    }

    /// Generates the `schemars` [`Schema`] for `gap.toml`.
    #[must_use]
    pub fn json_schema() -> Schema {
        schema_for!(Self)
    }

    /// Renders `docs/config.schema.json` with deterministic 2-space pretty-printing and a trailing
    /// newline.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Schema`] if JSON serialization fails.
    pub fn json_schema_pretty() -> Result<String, ConfigError> {
        let mut rendered = serde_json::to_string_pretty(&Self::json_schema())
            .map_err(|e| ConfigError::Schema(e.to_string()))?;
        rendered.push('\n');
        Ok(rendered)
    }
}

pub(crate) fn check_range<T: PartialOrd + fmt::Display>(
    field: &'static str,
    val: T,
    min: T,
    max: T,
) -> Result<(), ConfigError> {
    if val < min || val > max {
        return Err(ConfigError::Validation {
            field,
            reason: format!("value {val} outside allowed range {min}..={max}"),
        });
    }
    Ok(())
}

fn validate_enricher_config(cfg: &EnricherSectionConfig) -> Result<(), ConfigError> {
    if let Some(ep) = &cfg.endpoint {
        if !is_http_url(ep) || has_embedded_userinfo(ep) || ep.chars().any(char::is_control) {
            return Err(ConfigError::Validation {
                field: "ingest.enricher.endpoint",
                reason:
                    "must be a valid http:// or https:// URL without embedded credentials (INV-15)"
                        .to_owned(),
            });
        }
        if ep.starts_with("http://") && !cfg.allow_insecure_http {
            return Err(ConfigError::Validation {
                field: "ingest.enricher.endpoint",
                reason: "cleartext `http://` enricher endpoints require `ingest.enricher.allow_insecure_http = true` (`ING-037`)".to_owned(),
            });
        }
    }

    if matches!(
        cfg.provider,
        EnricherProviderKind::OpenaiCompatible | EnricherProviderKind::Anthropic
    ) {
        if cfg
            .endpoint
            .as_deref()
            .is_none_or(|ep| ep.trim().is_empty())
        {
            return Err(ConfigError::Validation {
                field: "ingest.enricher.endpoint",
                reason: "`ingest.enricher.endpoint` is required when `provider` is `openai_compatible` or `anthropic` (`ING-036`)".to_owned(),
            });
        }
        if cfg.model.as_deref().is_none_or(|m| m.trim().is_empty()) {
            return Err(ConfigError::Validation {
                field: "ingest.enricher.model",
                reason: "`ingest.enricher.model` is required when `provider` is `openai_compatible` or `anthropic` (`ING-036`)".to_owned(),
            });
        }
    }
    if cfg
        .model
        .as_deref()
        .is_some_and(|m| m.chars().any(char::is_control))
    {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.model",
            reason: "model identifier must not contain control characters".to_owned(),
        });
    }

    if cfg.provider == EnricherProviderKind::Anthropic
        && cfg.allow_cloud_enrichment
        && cfg.api_key_secret.is_none()
    {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.api_key_secret",
            reason: "`ingest.enricher.api_key_secret` is required when `provider = \"anthropic\"` and `allow_cloud_enrichment = true` (`ING-036`, `INV-15`)".to_owned(),
        });
    }

    if cfg.anthropic_version.trim().is_empty()
        || cfg.anthropic_version.chars().any(char::is_control)
    {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.anthropic_version",
            reason: "must be a non-empty version string without control characters (`ING-036`)"
                .to_owned(),
        });
    }
    if let Some(ver) = &cfg.azure_api_version
        && (ver.trim().is_empty() || ver.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.azure_api_version",
            reason: "must be a non-empty version token without whitespace or control characters (`ING-036`)".to_owned(),
        });
    }

    check_range("ingest.enricher.timeout_ms", cfg.timeout_ms, 500, 300_000)?;
    check_range("ingest.enricher.max_retries", cfg.max_retries, 0, 5)?;
    check_range(
        "ingest.enricher.max_prompt_bytes",
        cfg.max_prompt_bytes,
        512,
        131_072,
    )?;
    check_range(
        "ingest.enricher.max_response_bytes",
        cfg.max_response_bytes,
        4_096,
        4_194_304,
    )?;
    check_range("ingest.enricher.max_tokens", cfg.max_tokens, 128, 16_384)?;

    if cfg.tls_client_cert_secret.is_some() != cfg.tls_client_key_secret.is_some() {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.tls_client_cert_secret",
            reason: "`ingest.enricher.tls_client_cert_secret` and `ingest.enricher.tls_client_key_secret` must either both be set or both omitted (`INV-15`)".to_owned(),
        });
    }

    if !matches!(
        cfg.pqc_tls_mode.as_str(),
        "hybrid_preferred" | "hybrid_strict" | "classical_only"
    ) {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.pqc_tls_mode",
            reason: "must be `hybrid_preferred`, `hybrid_strict`, or `classical_only` (`SEC-112`, `ING-037`)".to_owned(),
        });
    }

    for (name, value) in &cfg.extra_headers {
        validate_enricher_extra_header(name, value)?;
    }

    for cidr in &cfg.local_cidrs {
        validate_local_cidr(cidr)?;
    }

    Ok(())
}

fn validate_enricher_extra_header(name: &str, value: &str) -> Result<(), ConfigError> {
    let valid_token = !name.is_empty()
        && name.trim() == name
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        });
    if !valid_token {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.extra_headers",
            reason: format!(
                "header name `{name}` must be a non-empty RFC 9110 token without whitespace or control characters"
            ),
        });
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "authorization"
            | "x-api-key"
            | "api-key"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "cookie"
            | "proxy-authorization"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
    ) {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.extra_headers",
            reason: format!("forbidden enricher header name `{name}`"),
        });
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(ConfigError::Validation {
            field: "ingest.enricher.extra_headers",
            reason: format!("header value for `{name}` contains forbidden control characters"),
        });
    }
    Ok(())
}

const fn v4_cidr_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn v6_cidr_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

const fn v4_bits(octets: [u8; 4], prefix: u8) -> (u32, u8) {
    (u32::from_be_bytes(octets) & v4_cidr_mask(prefix), prefix)
}

const fn v6_bits(segments: [u16; 8], prefix: u8) -> (u128, u8) {
    let raw = u128::from_be_bytes(
        Ipv6Addr::new(
            segments[0],
            segments[1],
            segments[2],
            segments[3],
            segments[4],
            segments[5],
            segments[6],
            segments[7],
        )
        .octets(),
    );
    (raw & v6_cidr_mask(prefix), prefix)
}

const fn v4_contained_in(net: u32, prefix: u8, super_net: u32, super_prefix: u8) -> bool {
    prefix >= super_prefix && (net & v4_cidr_mask(super_prefix)) == super_net
}

const fn v4_overlaps(net_a: u32, prefix_a: u8, net_b: u32, prefix_b: u8) -> bool {
    let min_prefix = if prefix_a < prefix_b {
        prefix_a
    } else {
        prefix_b
    };
    let mask = v4_cidr_mask(min_prefix);
    (net_a & mask) == (net_b & mask)
}

const fn v6_contained_in(net: u128, prefix: u8, super_net: u128, super_prefix: u8) -> bool {
    prefix >= super_prefix && (net & v6_cidr_mask(super_prefix)) == super_net
}

const fn v6_overlaps(net_a: u128, prefix_a: u8, net_b: u128, prefix_b: u8) -> bool {
    let min_prefix = if prefix_a < prefix_b {
        prefix_a
    } else {
        prefix_b
    };
    let mask = v6_cidr_mask(min_prefix);
    (net_a & mask) == (net_b & mask)
}

fn validate_local_cidr(raw: &str) -> Result<(), ConfigError> {
    validate_local_cidr_for("ingest.enricher.local_cidrs", raw)
}

pub(crate) fn validate_local_cidr_for(field: &'static str, raw: &str) -> Result<(), ConfigError> {
    const ALLOWED_V4: &[(u32, u8)] = &[
        v4_bits([127, 0, 0, 0], 8),    // loopback
        v4_bits([10, 0, 0, 0], 8),     // RFC 1918
        v4_bits([172, 16, 0, 0], 12),  // RFC 1918
        v4_bits([192, 168, 0, 0], 16), // RFC 1918
        v4_bits([100, 64, 0, 0], 10),  // RFC 6598
    ];
    const FORBIDDEN_V4: &[(u32, u8)] = &[
        v4_bits([169, 254, 169, 254], 32), // AWS/GCP/Azure/OpenStack IMDS
        v4_bits([169, 254, 170, 2], 32),   // AWS ECS IMDS
        v4_bits([100, 100, 100, 200], 32), // Alibaba Cloud IMDS
        v4_bits([169, 254, 0, 0], 16),     // Link-local
        v4_bits([0, 0, 0, 0], 8),          // Unspecified
        v4_bits([224, 0, 0, 0], 4),        // Multicast
    ];
    const ALLOWED_V6: &[(u128, u8)] = &[
        v6_bits([0, 0, 0, 0, 0, 0, 0, 1], 128),    // loopback ::1/128
        v6_bits([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7), // RFC 4193
    ];
    const FORBIDDEN_V6: &[(u128, u8)] = &[
        v6_bits([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], 128), // AWS EC2 IPv6 IMDS
        v6_bits([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),            // Link-local
        v6_bits([0, 0, 0, 0, 0, 0, 0, 0], 128),                // Unspecified
        v6_bits([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),             // Multicast
    ];

    if raw.is_empty()
        || raw.trim() != raw
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ConfigError::Validation {
            field,
            reason: "CIDR entry must be non-empty without whitespace or control characters"
                .to_owned(),
        });
    }
    let Some((ip_str, prefix_str)) = raw.split_once('/') else {
        return Err(ConfigError::Validation {
            field,
            reason: format!("invalid CIDR `{raw}`: expected `<ip>/<prefix>`"),
        });
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::Validation {
            field,
            reason: format!("invalid CIDR prefix in `{raw}`"),
        });
    }
    let prefix: u8 = prefix_str.parse().map_err(|_| ConfigError::Validation {
        field,
        reason: format!("invalid CIDR prefix in `{raw}`"),
    })?;
    let ip: IpAddr = ip_str.parse().map_err(|_| ConfigError::Validation {
        field,
        reason: format!("invalid CIDR IP address in `{raw}`"),
    })?;

    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(ConfigError::Validation {
                    field,
                    reason: format!("IPv4 CIDR prefix out of range in `{raw}`"),
                });
            }
            let net = u32::from_be_bytes(v4.octets()) & v4_cidr_mask(prefix);
            let allowed = ALLOWED_V4
                .iter()
                .any(|&(s_net, s_pref)| v4_contained_in(net, prefix, s_net, s_pref));
            let overlaps_forbidden = FORBIDDEN_V4
                .iter()
                .any(|&(f_net, f_pref)| v4_overlaps(net, prefix, f_net, f_pref));
            if !allowed || overlaps_forbidden {
                return Err(ConfigError::Validation {
                    field,
                    reason: format!(
                        "CIDR `{raw}` must be strictly contained in loopback/RFC1918/RFC4193/RFC6598 and must not overlap cloud metadata, link-local, unspecified, multicast, or public ranges (`ING-037`, `ING-039`)"
                    ),
                });
            }
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(ConfigError::Validation {
                    field,
                    reason: format!("IPv6 CIDR prefix out of range in `{raw}`"),
                });
            }
            let net = u128::from_be_bytes(v6.octets()) & v6_cidr_mask(prefix);
            let allowed = ALLOWED_V6
                .iter()
                .any(|&(s_net, s_pref)| v6_contained_in(net, prefix, s_net, s_pref));
            let overlaps_forbidden = FORBIDDEN_V6
                .iter()
                .any(|&(f_net, f_pref)| v6_overlaps(net, prefix, f_net, f_pref));
            if !allowed || overlaps_forbidden {
                return Err(ConfigError::Validation {
                    field,
                    reason: format!(
                        "CIDR `{raw}` must be strictly contained in loopback/RFC1918/RFC4193/RFC6598 and must not overlap cloud metadata, link-local, unspecified, multicast, or public ranges (`ING-037`, `ING-039`)"
                    ),
                });
            }
        }
    }
    let _ = Ipv4Addr::UNSPECIFIED;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

    // spec: INV-15, SEC-040
    #[test]
    fn inv_15_secret_ref_accepts_uri_schemes_and_redacts_inline_secrets() {
        let vault: SecretRef = "secret://vault/billing-api-key"
            .parse()
            .expect("valid secret://");
        assert_eq!(vault.to_string(), "secret://vault/billing-api-key");

        let env_ref: SecretRef = "env://GAP_BILLING_TOKEN".parse().expect("valid env://");
        assert_eq!(env_ref.to_string(), "env://GAP_BILLING_TOKEN");

        let file_ref: SecretRef = "file:///etc/gap/tls.key".parse().expect("valid file:///");
        assert_eq!(file_ref.to_string(), "file:///etc/gap/tls.key");

        let canary = "sk-live-super-sensitive-inline-secret";
        let err = canary
            .parse::<SecretRef>()
            .expect_err("inline secret must fail");
        assert!(
            !err.to_string().contains(canary),
            "SecretRefError must never echo inline secret values (INV-15)"
        );

        let toml_inline = format!("[auth]\nintrospection_client_secret = \"{canary}\"\n");
        let cfg_err = GapConfig::from_toml_str(&toml_inline)
            .expect_err("inline secret in gap.toml must fail");
        assert!(
            !cfg_err.to_string().contains(canary),
            "ConfigError must never echo inline secret values (INV-15)"
        );
    }

    // spec: GQL-040, GQL-060, SEC-001, SEC-002, OPS-001
    #[test]
    fn gap_toml_defaults_deny_unknown_fields_and_enforce_spec_ranges() {
        let cfg = GapConfig::from_toml_str("").expect("empty gap.toml uses spec defaults");
        assert_eq!(cfg.profile, Profile::Prod);
        assert_eq!(cfg.effective_operation_mode(), OperationMode::Hybrid);
        assert_eq!(cfg.limits.traverse_max_depth, 16);

        let unknown_top = GapConfig::from_toml_str("unknown_top_key = true\n");
        assert!(unknown_top.is_err());

        let unknown_nested = GapConfig::from_toml_str("[server]\nextra_port = 9999\n");
        assert!(unknown_nested.is_err());

        let prod_anon =
            GapConfig::from_toml_str("profile = \"prod\"\n[auth]\nallow_anonymous = true\n");
        assert!(prod_anon.is_err());

        let dev_anon =
            GapConfig::from_toml_str("profile = \"dev\"\n[auth]\nallow_anonymous = true\n")
                .expect("anonymous allowed in dev profile");
        assert_eq!(dev_anon.effective_operation_mode(), OperationMode::Open);

        let depth_too_high = GapConfig::from_toml_str("[limits]\ntraverse_max_depth = 17\n");
        assert!(depth_too_high.is_err());
    }

    // spec: INV-15, OPS-010 (ADR-018)
    #[test]
    fn gap_env_double_underscore_overrides_apply_and_reject_unknown_keys() {
        let base_toml = r#"
profile = "dev"

[server]
listen = "127.0.0.1:8080"

[limits]
max_cost_units = 10000
"#;
        let cfg = GapConfig::from_toml_and_env(
            base_toml,
            [
                ("GAP_SERVER__LISTEN", "0.0.0.0:9443"),
                ("GAP_GATEWAY__DEFAULT_TENANT", "acme-prod"),
                ("GAP_LIMITS__MAX_COST_UNITS", "50000"),
                ("GAP_TELEMETRY__LOG_JSON", "false"),
                ("GAP_TELEMETRY__HEAD_SAMPLE_RATIO", "0.25"),
                (
                    "GAP_AUTH__INTROSPECTION_CLIENT_SECRET",
                    "secret://vault/oidc",
                ),
                ("UNRELATED_ENV_VAR", "ignored"),
            ],
        )
        .expect("valid GAP_*__* overrides succeed");

        assert_eq!(cfg.server.listen, "0.0.0.0:9443");
        assert_eq!(cfg.gateway.default_tenant.as_str(), "acme-prod");
        assert_eq!(cfg.limits.max_cost_units, 50_000);
        assert!(!cfg.telemetry.log_json);
        assert!((cfg.telemetry.head_sample_ratio - 0.25).abs() < f64::EPSILON);
        assert_eq!(
            cfg.auth
                .introspection_client_secret
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("secret://vault/oidc")
        );

        let bad_env = GapConfig::from_toml_and_env("", [("GAP_SERVER__NO_SUCH_FIELD", "123")]);
        assert!(bad_env.is_err(), "unknown GAP_*__* key must fail");

        let empty_seg = GapConfig::from_toml_and_env("", [("GAP_SERVER__", "123")]);
        assert!(empty_seg.is_err());
    }

    // spec: OPS-001, DATA-014, RTE-007
    #[test]
    fn config_schema_file_is_up_to_date() {
        let schema_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/config.schema.json");
        let expected = GapConfig::json_schema_pretty().expect("generate JSON schema");
        let committed = fs::read_to_string(&schema_path)
            .expect("docs/config.schema.json must exist in repository");
        assert_eq!(
            committed, expected,
            "docs/config.schema.json is out of date with GapConfig::json_schema_pretty()"
        );
        for proto in [
            "\"openapi\"",
            "\"mcp\"",
            "\"a2a\"",
            "\"vector\"",
            "\"peer\"",
            "\"graphql\"",
            "\"sql\"",
            "\"grpc\"",
            "\"cli\"",
            "\"code\"",
            "\"ndc\"",
            "\"olap\"",
            "\"surreal\"",
            "\"browser\"",
            "\"computer\"",
        ] {
            assert!(
                committed.contains(proto),
                "docs/config.schema.json missing v1.2a BranchProtocol variant {proto}"
            );
        }
        for embed_tok in [
            "\"embeddings\"",
            "\"in_process\"",
            "\"openai_compatible\"",
            "\"ollama\"",
            "\"gemini\"",
            "\"cohere\"",
            "\"truncate_dimensions\"",
            "\"allow_cloud_embeddings\"",
        ] {
            assert!(
                committed.contains(embed_tok),
                "docs/config.schema.json missing M13 embeddings schema token {embed_tok}"
            );
        }
        for m16_tok in [
            "\"transport_modes\"",
            "\"local_ipc\"",
            "\"offline_lan\"",
            "\"http_server\"",
            "\"response_cache\"",
            "\"cluster_quota\"",
            "\"cluster_replicas\"",
        ] {
            assert!(
                committed.contains(m16_tok),
                "docs/config.schema.json missing M16 schema token {m16_tok}"
            );
        }
        for m17_tok in [
            "\"thread_per_core\"",
            "\"work_stealing\"",
            "\"tcp_nodelay\"",
            "\"listen_backlog\"",
            "\"fast_path\"",
            "\"operation_cache_enabled\"",
            "\"pre_parse_response_cache\"",
            "\"micro_batch\"",
            "\"wait_strategy\"",
        ] {
            assert!(
                committed.contains(m17_tok),
                "docs/config.schema.json missing M17 schema token {m17_tok}"
            );
        }
        for m18_tok in [
            "\"gemini_decisions\"",
            "\"tls_ca_secret\"",
            "\"use_system_ca_bundle\"",
            "\"pqc_tls_mode\"",
        ] {
            assert!(
                committed.contains(m18_tok),
                "docs/config.schema.json missing M18 schema token {m18_tok}"
            );
        }
        for m19_tok in [
            "\"cdp_endpoint\"",
            "\"webmcp_enabled\"",
            "\"local_desktop\"",
            "\"allowed_apps\"",
            "\"max_actions_per_session\"",
        ] {
            assert!(
                committed.contains(m19_tok),
                "docs/config.schema.json missing M19 schema token {m19_tok}"
            );
        }
        for m21_tok in [
            "\"engine\"",
            "\"bloom_semi_join\"",
            "\"idempotency_shield\"",
            "\"quantized_vector_mode\"",
            "\"redactor_automaton\"",
            "\"cedar_bitset_eval\"",
            "\"slot_pool_ring\"",
            "\"semi_join_selectivity_threshold\"",
            "\"bloom_fpr\"",
            "\"max_bloom_bytes\"",
        ] {
            assert!(
                committed.contains(m21_tok),
                "docs/config.schema.json missing M21 schema token {m21_tok}"
            );
        }
        for peer_tok in [
            "\"unix\"",
            "\"stdio\"",
            "\"ssh\"",
            "\"ssh_known_hosts_file\"",
        ] {
            assert!(
                committed.contains(peer_tok),
                "docs/config.schema.json missing local/SSH peer schema token {peer_tok}"
            );
        }
        for m22_tok in [
            "\"lsp\"",
            "\"docs\"",
            "\"media\"",
            "\"fleet_introspection\"",
            "\"retrieval_mode\"",
            "\"external_grammar_plugins\"",
            "\"max_cost_micros\"",
        ] {
            assert!(
                committed.contains(m22_tok),
                "docs/config.schema.json missing M22 schema token {m22_tok}"
            );
        }
        for m23_tok in [
            "\"wasm_grammar_plugins\"",
            "\"max_fuel\"",
            "\"max_memory_bytes\"",
            "\"uno_bridge\"",
            "\"allow_loopback_http\"",
            "\"allow_live_write\"",
            "\"providers\"",
            "\"comfyui\"",
            "\"omnistudio\"",
            "\"cost_per_second_micros\"",
        ] {
            assert!(
                committed.contains(m23_tok),
                "docs/config.schema.json missing M23 schema token {m23_tok}"
            );
        }
    }

    // spec: OPS-005, INV-15
    #[test]
    fn http3_config_validation_enforces_prod_tls_and_supports_env_overrides() {
        let prod_missing_tls = GapConfig::from_toml_str(
            "profile = \"prod\"\n[server]\nhttp3_listen = \"127.0.0.1:8443\"\n",
        );
        assert!(
            matches!(
                prod_missing_tls,
                Err(ConfigError::Validation {
                    field: "server.http3_listen",
                    ..
                })
            ),
            "prod http3_listen without TLS secrets must fail closed"
        );

        let prod_self_signed =
            GapConfig::from_toml_str("profile = \"prod\"\n[server]\ntls_self_signed_dev = true\n");
        assert!(matches!(
            prod_self_signed,
            Err(ConfigError::Validation {
                field: "server.tls_self_signed_dev",
                ..
            })
        ));

        let mismatched_tls = GapConfig::from_toml_str(
            "profile = \"dev\"\n[server]\ntls_cert_secret = \"file:///etc/gap/cert.pem\"\n",
        );
        assert!(matches!(
            mismatched_tls,
            Err(ConfigError::Validation {
                field: "server.tls_cert_secret",
                ..
            })
        ));

        let prod_valid = GapConfig::from_toml_str(
            "profile = \"prod\"\n[server]\nhttp3_listen = \"0.0.0.0:8443\"\ntls_cert_secret = \"file:///etc/gap/cert.pem\"\ntls_key_secret = \"file:///etc/gap/key.pem\"\n",
        )
        .expect("prod with explicit TLS secret refs must succeed");
        assert_eq!(
            prod_valid.server.http3_listen.as_deref(),
            Some("0.0.0.0:8443")
        );

        let dev_env = GapConfig::from_toml_and_env(
            "profile = \"dev\"\n",
            [
                ("GAP_SERVER__HTTP3_LISTEN", "127.0.0.1:8443"),
                ("GAP_SERVER__TLS_SELF_SIGNED_DEV", "true"),
            ],
        )
        .expect("dev with env http3_listen override must succeed");
        assert_eq!(
            dev_env.server.http3_listen.as_deref(),
            Some("127.0.0.1:8443")
        );
        assert!(dev_env.server.tls_self_signed_dev);
    }

    // spec: RTE-049, INV-15
    #[test]
    fn router_decision_provider_validation_enforces_endpoint_and_prod_secret() {
        let missing_ep =
            GapConfig::from_toml_str("profile = \"dev\"\n[router]\nprovider = \"jev\"\n");
        assert!(matches!(
            missing_ep,
            Err(ConfigError::Validation {
                field: "router.endpoint",
                ..
            })
        ));

        let prod_missing_key = GapConfig::from_toml_str(
            "profile = \"prod\"\n[router]\nprovider = \"gemini_decision_1\"\nendpoint = \"http://127.0.0.1:4200\"\n",
        );
        assert!(matches!(
            prod_missing_key,
            Err(ConfigError::Validation {
                field: "router.api_key_secret",
                ..
            })
        ));

        let valid = GapConfig::from_toml_str(
            "profile = \"prod\"\n[router]\nprovider = \"gemini_decision_1\"\nendpoint = \"http://127.0.0.1:4200\"\napi_key_secret = \"env://GEMINI_API_KEY\"\ntimeout_ms = 250\n",
        )
        .expect("prod router with env secret ref must validate");
        assert_eq!(valid.router.provider, RouterProviderConfig::GeminiDecision1);
        assert_eq!(valid.router.timeout_ms, 250);
    }

    // spec: RTE-048, RTE-049, RTE-051
    #[test]
    fn router_gemini_decisions_v2_and_legacy_v1_compat() {
        let missing_ep = GapConfig::from_toml_str(
            "profile = \"dev\"\n[router]\nprovider = \"gemini_decisions\"\n",
        );
        assert!(matches!(
            missing_ep,
            Err(ConfigError::Validation {
                field: "router.endpoint",
                ..
            })
        ));

        let prod_missing_key = GapConfig::from_toml_str(
            "profile = \"prod\"\n[router]\nprovider = \"gemini_decisions\"\nendpoint = \"https://generativelanguage.googleapis.com\"\n",
        );
        assert!(matches!(
            prod_missing_key,
            Err(ConfigError::Validation {
                field: "router.api_key_secret",
                ..
            })
        ));

        let v2_primary = GapConfig::from_toml_str(
            "profile = \"prod\"\n[router]\nprovider = \"gemini_decisions\"\nendpoint = \"https://generativelanguage.googleapis.com\"\napi_key_secret = \"env://GEMINI_API_KEY\"\n",
        )
        .expect("gemini_decisions validates in prod");
        assert_eq!(
            v2_primary.router.provider,
            RouterProviderConfig::GeminiDecisions
        );
        let serialized_provider = toml::to_string(&v2_primary.router).expect("serialize router");
        assert!(serialized_provider.contains("provider = \"gemini_decisions\""));

        let v2_alias = GapConfig::from_toml_str(
            "profile = \"prod\"\n[router]\nprovider = \"gemini_decision_2\"\nendpoint = \"https://generativelanguage.googleapis.com\"\nmodel = \"gemini-decision-2\"\napi_key_secret = \"env://GEMINI_API_KEY\"\n",
        )
        .expect("gemini_decision_2 alias must map to GeminiDecisions");
        assert_eq!(
            v2_alias.router.provider,
            RouterProviderConfig::GeminiDecisions
        );
        assert_eq!(v2_alias.router.model.as_deref(), Some("gemini-decision-2"));

        let v1_compat = GapConfig::from_toml_str(
            "profile = \"dev\"\n[router]\nprovider = \"gemini_decision_1\"\nendpoint = \"http://127.0.0.1:4200\"\n",
        )
        .expect("legacy gemini_decision_1 stays backwards compatible");
        assert_eq!(
            v1_compat.router.provider,
            RouterProviderConfig::GeminiDecision1
        );
    }

    // spec: RTE-047, RTE-049, RTE-051
    #[test]
    fn router_laya_serve_and_jev_lts_preserve_legacy_compat_and_validate_bounds() {
        let missing_laya_ep =
            GapConfig::from_toml_str("profile = \"dev\"\n[router]\nprovider = \"laya_serve\"\n");
        assert!(matches!(
            missing_laya_ep,
            Err(ConfigError::Validation {
                field: "router.endpoint",
                ..
            })
        ));

        for alias in ["laya_serve", "laya", "laya_v06", "laya_vega"] {
            let parsed = GapConfig::from_toml_and_env(
                &format!(
                    "profile = \"prod\"\n[router]\nprovider = \"{alias}\"\nendpoint = \"https://laya.example.com\"\nmodel = \"vega\"\n"
                ),
                [
                    ("GAP_ROUTER__MIN_CONFIDENCE", "0.75"),
                    ("GAP_ROUTER__MAX_LEN", "73728"),
                ],
            )
            .expect("laya_serve alias validates in prod without required api_key_secret");
            assert_eq!(parsed.router.provider, RouterProviderConfig::LayaServe);
            assert_eq!(parsed.router.model.as_deref(), Some("vega"));
            assert_eq!(parsed.router.min_confidence, Some(0.75));
            assert_eq!(parsed.router.max_len, Some(73_728));
            let serialized = toml::to_string(&parsed.router).expect("serialize laya_serve");
            assert!(serialized.contains("provider = \"laya_serve\""));
        }

        let legacy_laya = GapConfig::from_toml_str(
            "profile = \"dev\"\n[router]\nprovider = \"receptron_laya\"\nendpoint = \"http://127.0.0.1:4100\"\n",
        )
        .expect("legacy receptron_laya stays backwards compatible");
        assert_eq!(
            legacy_laya.router.provider,
            RouterProviderConfig::ReceptronLaya
        );

        let prod_jev_lts_missing_key = GapConfig::from_toml_str(
            "profile = \"prod\"\n[router]\nprovider = \"jev_lts\"\nendpoint = \"https://api.typesafe.ai\"\n",
        );
        assert!(matches!(
            prod_jev_lts_missing_key,
            Err(ConfigError::Validation {
                field: "router.api_key_secret",
                ..
            })
        ));

        for alias in ["jev_lts", "jev_1_16", "jev_ltsafe"] {
            let parsed = GapConfig::from_toml_str(&format!(
                "profile = \"prod\"\n[router]\nprovider = \"{alias}\"\nendpoint = \"https://api.typesafe.ai\"\napi_key_secret = \"env://JEV_API_KEY\"\n"
            ))
            .expect("jev_lts alias validates in prod with api_key_secret");
            assert_eq!(parsed.router.provider, RouterProviderConfig::JevLts);
            let serialized = toml::to_string(&parsed.router).expect("serialize jev_lts");
            assert!(serialized.contains("provider = \"jev_lts\""));
        }

        for bad_mc in [-0.01, 1.01] {
            let err = GapConfig::from_toml_str(&format!("[router]\nmin_confidence = {bad_mc}\n"))
                .expect_err("out-of-range router.min_confidence must fail");
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "router.min_confidence",
                    ..
                }
            ));
        }
        for bad_len in [32_usize, 200_000_usize] {
            let err = GapConfig::from_toml_str(&format!("[router]\nmax_len = {bad_len}\n"))
                .expect_err("out-of-range router.max_len must fail");
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "router.max_len",
                    ..
                }
            ));
        }
    }

    // spec: RTE-049, RTE-051, SEC-112, INV-15
    #[test]
    fn router_tls_defaults_overrides_and_pqc_mode_validation() {
        let defaults = GapConfig::from_toml_str("").expect("default config validates");
        assert_eq!(defaults.router.tls_ca_secret, None);
        assert!(defaults.router.use_system_ca_bundle);
        assert_eq!(defaults.router.pqc_tls_mode, "hybrid_preferred");

        for mode in ["hybrid_preferred", "hybrid_strict", "classical_only"] {
            let cfg = GapConfig::from_toml_and_env(
                &format!(
                    "profile = \"prod\"\n[router]\nprovider = \"jev\"\nendpoint = \"https://api.typesafe.ai\"\nmodel = \"jev-1.16.0\"\napi_key_secret = \"env://JEV_API_KEY\"\ntls_ca_secret = \"file:///etc/gap/ca.pem\"\npqc_tls_mode = \"{mode}\"\n"
                ),
                [("GAP_ROUTER__USE_SYSTEM_CA_BUNDLE", "false")],
            )
            .expect("valid router TLS config and env override must validate");
            assert_eq!(
                cfg.router.tls_ca_secret,
                Some(SecretRef::File {
                    path: "/etc/gap/ca.pem".to_owned()
                })
            );
            assert!(!cfg.router.use_system_ca_bundle);
            assert_eq!(cfg.router.pqc_tls_mode, mode);
        }

        for bad_mode in ["", "mlkem_only", "tls12_only"] {
            let err =
                GapConfig::from_toml_str(&format!("[router]\npqc_tls_mode = \"{bad_mode}\"\n"))
                    .expect_err("invalid router.pqc_tls_mode must fail");
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "router.pqc_tls_mode",
                    ..
                }
            ));
        }

        let canary = "inline-ca-pem-canary";
        let err = GapConfig::from_toml_str(&format!("[router]\ntls_ca_secret = \"{canary}\"\n"))
            .expect_err("inline router.tls_ca_secret must fail");
        assert!(!err.to_string().contains(canary));
    }

    // spec: OPS-001, REC-007, FED-002, FED-009, INV-20
    #[test]
    fn m8_federation_and_audit_config_defaults_ranges_and_env_overrides() {
        let defaults = GapConfig::from_toml_str("").expect("default config");
        assert!(defaults.audit.receipts_enabled);
        assert!(!defaults.audit.sync_read_receipts);
        assert!(defaults.audit.pseudonymous_chain_id);
        assert!(defaults.audit.anchor_v2_enabled);
        assert_eq!(defaults.audit.anchor_interval_secs, 600);
        assert!(!defaults.federation.inbound_enabled);
        assert_eq!(defaults.federation.max_hops, 4);
        assert!(defaults.federation.peers.is_empty());
        assert_eq!(defaults.limits.max_pipeline_steps, 16);
        assert_eq!(defaults.limits.max_pipeline_fanout, 1000);
        assert!(!defaults.limits.allow_per_key_fallback);

        let overridden = GapConfig::from_toml_and_env(
            "profile = \"dev\"\n",
            [
                ("GAP_FEDERATION__INBOUND_ENABLED", "true"),
                ("GAP_FEDERATION__MAX_HOPS", "6"),
                ("GAP_AUDIT__SYNC_READ_RECEIPTS", "true"),
                ("GAP_AUDIT__ANCHOR_INTERVAL_SECS", "120"),
                ("GAP_LIMITS__MAX_PIPELINE_STEPS", "8"),
                ("GAP_LIMITS__MAX_PIPELINE_FANOUT", "250"),
                ("GAP_LIMITS__ALLOW_PER_KEY_FALLBACK", "true"),
            ],
        )
        .expect("env overrides for audit/federation/limits must parse");
        assert!(overridden.federation.inbound_enabled);
        assert_eq!(overridden.federation.max_hops, 6);
        assert!(overridden.audit.sync_read_receipts);
        assert_eq!(overridden.audit.anchor_interval_secs, 120);
        assert_eq!(overridden.limits.max_pipeline_steps, 8);
        assert_eq!(overridden.limits.max_pipeline_fanout, 250);
        assert!(overridden.limits.allow_per_key_fallback);

        assert!(
            GapConfig::from_toml_str("[federation]\nmax_hops = 0\n").is_err(),
            "max_hops = 0 must fail"
        );
        assert!(
            GapConfig::from_toml_str("[federation]\nmax_hops = 17\n").is_err(),
            "max_hops = 17 must fail"
        );
        assert!(
            GapConfig::from_toml_str("[audit]\nanchor_interval_secs = 5\n").is_err(),
            "anchor_interval_secs < 10 must fail"
        );
        assert!(
            GapConfig::from_toml_str("[limits]\nmax_pipeline_steps = 0\n").is_err(),
            "max_pipeline_steps = 0 must fail"
        );
        assert!(
            GapConfig::from_toml_str("profile = \"prod\"\n[federation]\ninbound_enabled = true\n")
                .is_err(),
            "prod inbound federation without mTLS/JWKS must fail closed"
        );
    }

    // spec: OPS-001, FED-008, INV-15
    #[test]
    fn token_exchange_endpoint_validation_enforces_http_url_and_forbids_userinfo() {
        let valid_https = GapConfig::from_toml_str(
            "[federation.token_exchange]\nendpoint = \"https://sts.example.com/oauth/token\"\n",
        )
        .expect("valid https token_exchange.endpoint must succeed");
        assert_eq!(
            valid_https.federation.token_exchange.endpoint.as_deref(),
            Some("https://sts.example.com/oauth/token")
        );

        let valid_http = GapConfig::from_toml_str(
            "[federation.token_exchange]\nendpoint = \"http://127.0.0.1:9000/token\"\n",
        )
        .expect("valid http token_exchange.endpoint must succeed");
        assert_eq!(
            valid_http.federation.token_exchange.endpoint.as_deref(),
            Some("http://127.0.0.1:9000/token")
        );

        for (label, ep) in [
            ("empty", ""),
            ("whitespace", "   "),
            ("ftp scheme", "ftp://sts.example.com/token"),
            ("relative path", "/oauth/token"),
            ("userinfo", "https://client:secret@sts.example.com/token"),
        ] {
            let toml = format!("[federation.token_exchange]\nendpoint = \"{ep}\"\n");
            let err = GapConfig::from_toml_str(&toml).expect_err(&format!(
                "invalid token_exchange.endpoint ({label}) must fail"
            ));
            assert!(
                matches!(
                    err,
                    ConfigError::Validation {
                        field: "federation.token_exchange.endpoint",
                        ..
                    }
                ),
                "unexpected error variant for `{label}`: {err:?}"
            );
        }
    }

    // spec: ING-033, ING-036, INV-15
    #[test]
    fn enricher_config_defaults_providers_secrets_and_env_overrides() {
        let defaults = GapConfig::from_toml_str("").expect("default config validates in prod");
        let e = &defaults.ingest.enricher;
        assert_eq!(e.provider, EnricherProviderKind::Null);
        assert_eq!(e.endpoint, None);
        assert_eq!(e.model, None);
        assert_eq!(e.api_key_secret, None);
        assert_eq!(e.auth_header, EnricherAuthHeaderKind::Bearer);
        assert_eq!(e.azure_api_version, None);
        assert_eq!(e.anthropic_version, "2023-06-01");
        assert!(!e.allow_cloud_enrichment);
        assert!(e.redact_before_cloud);
        assert!(!e.allow_insecure_http);
        assert!(e.local_cidrs.is_empty());
        assert_eq!(e.timeout_ms, 30_000);
        assert_eq!(e.max_retries, 2);
        assert_eq!(e.max_prompt_bytes, 16_384);
        assert_eq!(e.max_response_bytes, 524_288);
        assert_eq!(e.max_tokens, 2_048);
        assert!(e.use_response_format);
        assert!(e.extra_headers.is_empty());
        assert_eq!(e.tls_ca_secret, None);
        assert_eq!(e.tls_client_cert_secret, None);
        assert_eq!(e.tls_client_key_secret, None);
        assert!(e.use_system_ca_bundle);
        assert_eq!(e.pqc_tls_mode, "hybrid_preferred");

        let heuristic = GapConfig::from_toml_str("[ingest.enricher]\nprovider = \"heuristic\"\n")
            .expect("heuristic enricher validates without endpoint/model");
        assert_eq!(
            heuristic.ingest.enricher.provider,
            EnricherProviderKind::Heuristic
        );

        let openai = GapConfig::from_toml_and_env(
            r#"
[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://my-azure.openai.azure.com/openai/deployments/gpt4"
model = "gpt-4o"
auth_header = "api_key"
azure_api_version = "2024-10-21"
api_key_secret = "env://AZURE_OPENAI_KEY"
tls_ca_secret = "file:///etc/gap/ca.pem"
tls_client_cert_secret = "file:///etc/gap/client.crt"
tls_client_key_secret = "file:///etc/gap/client.key"
pqc_tls_mode = "hybrid_strict"
local_cidrs = ["10.42.0.0/16", "fd12:3456:789a::/48"]

[ingest.enricher.extra_headers]
x-org-id = "acme"
"#,
            [
                ("GAP_INGEST__ENRICHER__ALLOW_CLOUD_ENRICHMENT", "true"),
                ("GAP_INGEST__ENRICHER__REDACT_BEFORE_CLOUD", "false"),
                ("GAP_INGEST__ENRICHER__ALLOW_INSECURE_HTTP", "false"),
                ("GAP_INGEST__ENRICHER__USE_RESPONSE_FORMAT", "false"),
                ("GAP_INGEST__ENRICHER__USE_SYSTEM_CA_BUNDLE", "false"),
                ("GAP_INGEST__ENRICHER__TIMEOUT_MS", "45000"),
                ("GAP_INGEST__ENRICHER__MAX_RETRIES", "4"),
                ("GAP_INGEST__ENRICHER__MAX_PROMPT_BYTES", "32768"),
                ("GAP_INGEST__ENRICHER__MAX_RESPONSE_BYTES", "1048576"),
                ("GAP_INGEST__ENRICHER__MAX_TOKENS", "4096"),
            ],
        )
        .expect("env overrides on [ingest.enricher] parse and validate");

        let oe = &openai.ingest.enricher;
        assert_eq!(oe.provider, EnricherProviderKind::OpenaiCompatible);
        assert_eq!(oe.auth_header, EnricherAuthHeaderKind::ApiKey);
        assert_eq!(oe.azure_api_version.as_deref(), Some("2024-10-21"));
        assert!(oe.allow_cloud_enrichment);
        assert!(!oe.redact_before_cloud);
        assert!(!oe.allow_insecure_http);
        assert!(!oe.use_response_format);
        assert!(!oe.use_system_ca_bundle);
        assert_eq!(oe.timeout_ms, 45_000);
        assert_eq!(oe.max_retries, 4);
        assert_eq!(oe.max_prompt_bytes, 32_768);
        assert_eq!(oe.max_response_bytes, 1_048_576);
        assert_eq!(oe.max_tokens, 4_096);
        assert_eq!(oe.pqc_tls_mode, "hybrid_strict");
        assert_eq!(
            oe.extra_headers.get("x-org-id").map(String::as_str),
            Some("acme")
        );

        let canary = "sk-ant-inline-secret-canary";
        let inline_err = GapConfig::from_toml_str(&format!(
            "[ingest.enricher]\nprovider = \"anthropic\"\nendpoint = \"https://api.anthropic.com\"\nmodel = \"claude-sonnet-4-5\"\napi_key_secret = \"{canary}\"\n"
        ))
        .expect_err("inline enricher secret must fail");
        assert!(!inline_err.to_string().contains(canary));
    }

    // spec: ING-033, ING-036, ING-037
    #[test]
    fn enricher_config_validation_enforces_endpoints_secrets_ranges_headers_and_cidrs() {
        for (label, toml, expected_field) in [
            (
                "openai missing endpoint",
                "[ingest.enricher]\nprovider = \"openai_compatible\"\nmodel = \"llama3\"\n",
                "ingest.enricher.endpoint",
            ),
            (
                "anthropic missing model",
                "[ingest.enricher]\nprovider = \"anthropic\"\nendpoint = \"https://api.anthropic.com\"\n",
                "ingest.enricher.model",
            ),
            (
                "endpoint embedded userinfo",
                "[ingest.enricher]\nprovider = \"openai_compatible\"\nendpoint = \"https://user:pass@localhost:11434/v1\"\nmodel = \"llama3\"\n",
                "ingest.enricher.endpoint",
            ),
            (
                "endpoint non-http",
                "[ingest.enricher]\nendpoint = \"ftp://localhost:11434\"\n",
                "ingest.enricher.endpoint",
            ),
            (
                "http without allow_insecure_http",
                "[ingest.enricher]\nprovider = \"openai_compatible\"\nendpoint = \"http://127.0.0.1:11434/v1\"\nmodel = \"llama3\"\n",
                "ingest.enricher.endpoint",
            ),
            (
                "anthropic cloud without api_key_secret",
                "[ingest.enricher]\nprovider = \"anthropic\"\nendpoint = \"https://api.anthropic.com\"\nmodel = \"claude-sonnet-4-5\"\nallow_cloud_enrichment = true\n",
                "ingest.enricher.api_key_secret",
            ),
            (
                "timeout too low",
                "[ingest.enricher]\ntimeout_ms = 499\n",
                "ingest.enricher.timeout_ms",
            ),
            (
                "timeout too high",
                "[ingest.enricher]\ntimeout_ms = 300001\n",
                "ingest.enricher.timeout_ms",
            ),
            (
                "max_retries too high",
                "[ingest.enricher]\nmax_retries = 6\n",
                "ingest.enricher.max_retries",
            ),
            (
                "max_prompt_bytes too low",
                "[ingest.enricher]\nmax_prompt_bytes = 511\n",
                "ingest.enricher.max_prompt_bytes",
            ),
            (
                "max_prompt_bytes too high",
                "[ingest.enricher]\nmax_prompt_bytes = 131073\n",
                "ingest.enricher.max_prompt_bytes",
            ),
            (
                "max_response_bytes too low",
                "[ingest.enricher]\nmax_response_bytes = 4095\n",
                "ingest.enricher.max_response_bytes",
            ),
            (
                "max_response_bytes too high",
                "[ingest.enricher]\nmax_response_bytes = 4194305\n",
                "ingest.enricher.max_response_bytes",
            ),
            (
                "max_tokens too low",
                "[ingest.enricher]\nmax_tokens = 127\n",
                "ingest.enricher.max_tokens",
            ),
            (
                "max_tokens too high",
                "[ingest.enricher]\nmax_tokens = 16385\n",
                "ingest.enricher.max_tokens",
            ),
            (
                "unpaired tls client cert",
                "[ingest.enricher]\ntls_client_cert_secret = \"file:///etc/gap/client.crt\"\n",
                "ingest.enricher.tls_client_cert_secret",
            ),
            (
                "unpaired tls client key",
                "[ingest.enricher]\ntls_client_key_secret = \"file:///etc/gap/client.key\"\n",
                "ingest.enricher.tls_client_cert_secret",
            ),
            (
                "invalid pqc_tls_mode",
                "[ingest.enricher]\npqc_tls_mode = \"mlkem_only\"\n",
                "ingest.enricher.pqc_tls_mode",
            ),
        ] {
            let err = GapConfig::from_toml_str(toml)
                .expect_err(&format!("case `{label}` must fail validation"));
            assert!(
                matches!(err, ConfigError::Validation { field, .. } if field == expected_field),
                "case `{label}` expected field `{expected_field}`, got {err:?}"
            );
        }

        // Valid http:// when allow_insecure_http = true and valid Anthropic cloud with SecretRef.
        GapConfig::from_toml_str(
            "[ingest.enricher]\nprovider = \"openai_compatible\"\nendpoint = \"http://127.0.0.1:11434/v1\"\nmodel = \"llama3\"\nallow_insecure_http = true\n",
        )
        .expect("local http with allow_insecure_http = true validates");
        GapConfig::from_toml_str(
            "[ingest.enricher]\nprovider = \"anthropic\"\nendpoint = \"https://api.anthropic.com\"\nmodel = \"claude-sonnet-4-5\"\nallow_cloud_enrichment = true\napi_key_secret = \"env://ANTHROPIC_API_KEY\"\npqc_tls_mode = \"classical_only\"\n",
        )
        .expect("anthropic cloud with SecretRef validates");

        // Forbidden and malformed extra_headers.
        for bad_header in [
            "Authorization",
            "authorization",
            "X-API-Key",
            "api-key",
            "Host",
            "Content-Length",
            "Transfer-Encoding",
            "Cookie",
            "Proxy-Authorization",
            "bad header",
            "",
        ] {
            let toml = format!("[ingest.enricher.extra_headers]\n\"{bad_header}\" = \"value\"\n");
            let err = GapConfig::from_toml_str(&toml)
                .expect_err(&format!("extra header `{bad_header}` must fail"));
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "ingest.enricher.extra_headers",
                    ..
                }
            ));
        }
        for bad_val in ["foo\\r\\nInjected: 1", "foo\\nbar", "foo\\u0000bar"] {
            let toml = format!("[ingest.enricher.extra_headers]\nx-test = \"{bad_val}\"\n");
            let err = GapConfig::from_toml_str(&toml)
                .expect_err(&format!("header control char `{bad_val}` must fail"));
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "ingest.enricher.extra_headers",
                    ..
                }
            ));
        }

        // local_cidrs positive and negative matrix.
        GapConfig::from_toml_str(
            "[ingest.enricher]\nlocal_cidrs = [\"127.0.0.0/8\", \"10.0.0.0/8\", \"172.16.0.0/12\", \"192.168.0.0/16\", \"100.64.0.0/16\", \"::1/128\", \"fd12:3456:789a::/48\"]\n",
        )
        .expect("valid loopback/RFC1918/RFC6598-safe/RFC4193-safe local_cidrs must pass");

        for bad_cidr in [
            "",
            "10.0.0.1",
            "10.0.0.0/33",
            "not-an-ip/24",
            "0.0.0.0/0",
            "0.0.0.0/8",
            "169.254.0.0/16",
            "169.254.169.254/32",
            "169.254.170.2/32",
            "100.100.100.200/32",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "8.8.8.8/32",
            "172.0.0.0/8",
            "::/128",
            "fe80::/10",
            "ff00::/8",
            "fd00:ec2::254/128",
            "fd00::/8",
            "2001:db8::/32",
        ] {
            let toml = format!("[ingest.enricher]\nlocal_cidrs = [\"{bad_cidr}\"]\n");
            let err = GapConfig::from_toml_str(&toml).expect_err(&format!(
                "unsafe or malformed local_cidr `{bad_cidr}` must fail"
            ));
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "ingest.enricher.local_cidrs",
                    ..
                }
            ));
        }
    }

    // spec: GQL-063, GQL-064
    #[test]
    fn gateway_anti_harvesting_defaults_and_env_overrides() {
        let prod_default = GapConfig::from_toml_str("profile = \"prod\"\n").expect("prod defaults");
        assert!(!prod_default.effective_graphql_field_suggestions());
        assert!(!prod_default.gateway.graphql_disable_introspection);

        let dev_default = GapConfig::from_toml_str("profile = \"dev\"\n").expect("dev defaults");
        assert!(dev_default.effective_graphql_field_suggestions());

        let prod_overridden = GapConfig::from_toml_and_env(
            "profile = \"prod\"\n",
            [
                ("GAP_GATEWAY__GRAPHQL_FIELD_SUGGESTIONS", "true"),
                ("GAP_GATEWAY__GRAPHQL_DISABLE_INTROSPECTION", "true"),
            ],
        )
        .expect("env boolean overrides");
        assert!(prod_overridden.effective_graphql_field_suggestions());
        assert!(prod_overridden.gateway.graphql_disable_introspection);
    }

    // spec: OPS-050, OPS-051, RUN-096, RUN-097
    #[test]
    fn walking_skeleton_example_remains_backwards_compatible_with_m16_defaults() {
        let example_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/walking-skeleton/gap.toml");
        let raw = fs::read_to_string(&example_path).expect("walking-skeleton gap.toml must exist");
        let cfg =
            GapConfig::from_toml_str(&raw).expect("existing example config must parse cleanly");
        assert!(cfg.transport_modes.http_server.enabled);
        assert!(!cfg.transport_modes.local_ipc.enabled);
        assert!(!cfg.transport_modes.offline_lan.enabled);
        assert_eq!(cfg.transport_modes.active_mode_count(), 1);
        assert!(!cfg.gateway.response_cache.enabled);
        assert_eq!(cfg.limits.cluster_quota.cluster_replicas, 1);
    }

    // spec: OPS-059, RUN-101, RUN-105, RUN-107, RUN-108
    #[test]
    fn runtime_profile_fast_path_and_micro_batch_validation_and_env_overrides() {
        let cfg = GapConfig::from_toml_and_env(
            "[server.runtime]\ntopology = \"thread_per_core\"\nshards = 4\nwait_strategy = \"yield\"\ntcp_nodelay = false\nlisten_backlog = 2048\n[gateway.fast_path]\noperation_cache_enabled = true\noperation_cache_max_entries = 8192\npre_parse_response_cache = true\n[exec.micro_batch]\nenabled = true\nwindow_us = 150\nmax_batch = 32\nring_capacity = 512\n",
            [("GAP_SERVER__RUNTIME__LISTEN_BACKLOG", "4096")],
        )
        .expect("valid M17 config parses");
        assert_eq!(
            cfg.server.runtime.topology,
            crate::runtime_profile::RuntimeTopology::ThreadPerCore
        );
        assert_eq!(cfg.server.runtime.shards, Some(4));
        assert_eq!(
            cfg.server.runtime.wait_strategy,
            crate::ring::WaitStrategy::Yield
        );
        assert!(!cfg.server.runtime.tcp_nodelay);
        assert_eq!(cfg.server.runtime.listen_backlog, 4096);
        assert_eq!(cfg.gateway.fast_path.operation_cache_max_entries, 8192);
        assert!(cfg.exec.micro_batch.enabled);
        assert_eq!(cfg.exec.micro_batch.window_us, 150);
        assert_eq!(cfg.exec.micro_batch.max_batch, 32);
        assert_eq!(cfg.exec.micro_batch.ring_capacity, 512);

        let zero_shards = GapConfig::from_toml_str("[server.runtime]\nshards = 0\n");
        assert!(matches!(
            zero_shards,
            Err(ConfigError::Validation {
                field: "server.runtime.shards",
                ..
            })
        ));

        let non_pow2 =
            GapConfig::from_toml_str("[exec.micro_batch]\nenabled = true\nring_capacity = 100\n");
        assert!(matches!(
            non_pow2,
            Err(ConfigError::Validation {
                field: "exec.micro_batch.ring_capacity",
                ..
            })
        ));
    }

    // spec: INV-15, SEC-001, SEC-020, SEC-071, RUN-071, FED-008, OPS-010, RTE-049
    #[test]
    fn m20_env_override_ignores_secret_vars_and_validates_prod_security_urls_and_paths() {
        // Referenced `env://` GAP_* secret vars and recognized helper vars are skipped;
        // GAP_PROFILE applies; unknown unreferenced GAP_* vars fail closed.
        let secret_ref_toml = r#"
[auth]
introspection_client_secret = "env://GAP_BILLING_TOKEN"
[router]
provider = "http_sidecar"
endpoint = "https://router.example.com"
api_key_secret = "env://GAP_API_KEY"
"#;
        let cfg = GapConfig::from_toml_and_env(
            secret_ref_toml,
            [
                ("GAP_BILLING_TOKEN", "super-secret-token"),
                ("GAP_API_KEY", "another-secret"),
                ("GAP_PROFILE", "dev"),
            ],
        )
        .expect("referenced env:// GAP_* secret vars must not break deserialization");
        assert_eq!(cfg.profile, Profile::Dev);
        assert!(
            GapConfig::from_toml_and_env("", [("GAP_COMPLETELY_UNKNOWN_KEY_XYZ", "1")]).is_err(),
            "unknown unreferenced GAP_* env var must fail closed"
        );

        // Security posture checks.
        assert!(matches!(
            GapConfig::from_toml_str("profile = \"prod\"\n[security]\nallow_unsandboxed = true\n"),
            Err(ConfigError::Validation {
                field: "security.allow_unsandboxed",
                ..
            })
        ));
        assert!(matches!(
            GapConfig::from_toml_str(
                "profile = \"prod\"\n[security]\nfour_eyes_approval = false\n"
            ),
            Err(ConfigError::Validation {
                field: "security.four_eyes_approval",
                ..
            })
        ));
        GapConfig::from_toml_str(
            "profile = \"dev\"\n[security]\nallow_unsandboxed = true\nfour_eyes_approval = false\n",
        )
        .expect("dev profile permits relaxed security toggles");

        for (label, toml, expected_field) in [
            (
                "policy_dir traversal",
                "[security]\npolicy_dir = \"../policies\"\n",
                "security.policy_dir",
            ),
            (
                "policy_dir nul",
                "[security]\npolicy_dir = \"pol\\u0000icies\"\n",
                "security.policy_dir",
            ),
            (
                "sqlite_path traversal",
                "[storage]\nsqlite_path = \"../state.db\"\n",
                "storage.sqlite_path",
            ),
            (
                "blob_dir traversal",
                "[storage]\nblob_dir = \"blobs/../../etc\"\n",
                "storage.blob_dir",
            ),
            (
                "embeddings ca_cert_path traversal",
                "[embeddings]\nca_cert_path = \"../ca.pem\"\n",
                "embeddings.ca_cert_path",
            ),
            (
                "embeddings weights_path traversal",
                "[embeddings]\nweights_path = \"models/../evil.safetensors\"\n",
                "embeddings.weights_path",
            ),
            (
                "embeddings tokenizer_path nul",
                "[embeddings]\ntokenizer_path = \"tok\\u0000.json\"\n",
                "embeddings.tokenizer_path",
            ),
            (
                "jwks_uri userinfo",
                "[auth]\njwks_uri = \"https://u:p@idp.example.com/jwks\"\n",
                "auth.jwks_uri",
            ),
            (
                "jwks_uri remote http in prod",
                "profile = \"prod\"\n[auth]\njwks_uri = \"http://idp.example.com/jwks\"\n",
                "auth.jwks_uri",
            ),
            (
                "router.endpoint remote http in prod",
                "profile = \"prod\"\n[router]\nendpoint = \"http://router.example.com\"\n",
                "router.endpoint",
            ),
            (
                "router.endpoint userinfo",
                "[router]\nendpoint = \"https://u:p@router.example.com\"\n",
                "router.endpoint",
            ),
            (
                "token_exchange remote http in prod",
                "profile = \"prod\"\n[federation.token_exchange]\nendpoint = \"http://sts.example.com/token\"\n",
                "federation.token_exchange.endpoint",
            ),
            (
                "otlp_endpoint userinfo",
                "[telemetry]\notlp_endpoint = \"https://u:p@collector.example.com:4317\"\n",
                "telemetry.otlp_endpoint",
            ),
            (
                "otlp_endpoint control char",
                "[telemetry]\notlp_endpoint = \"http://127.0.0.1:4317/v1\\ntraces\"\n",
                "telemetry.otlp_endpoint",
            ),
        ] {
            let err = GapConfig::from_toml_str(toml)
                .expect_err(&format!("case `{label}` must fail validation"));
            assert!(
                matches!(err, ConfigError::Validation { field, .. } if field == expected_field),
                "case `{label}` expected `{expected_field}`, got {err:?}"
            );
        }

        // Federation peers cleartext rules.
        let peer_no_flag = GapConfig::from_toml_str(
            "profile = \"dev\"\n[[federation.peers]]\nid = \"p1\"\nendpoint = \"http://peer.example.com:8443\"\n",
        );
        assert!(matches!(
            peer_no_flag,
            Err(ConfigError::InvalidEntry { ref path, .. }) if path == "federation.peers[0].endpoint"
        ));
        let peer_prod_remote_insecure = GapConfig::from_toml_str(
            "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\nendpoint = \"http://peer.example.com:8443\"\nallow_insecure = true\n",
        );
        assert!(matches!(
            peer_prod_remote_insecure,
            Err(ConfigError::InvalidEntry { ref path, .. }) if path == "federation.peers[0].allow_insecure"
        ));
        GapConfig::from_toml_str(
            "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\nendpoint = \"http://127.0.0.1:8443\"\nallow_insecure = true\n",
        )
        .expect("loopback peer with allow_insecure = true allowed");
    }

    // spec: FED-020, FED-021, FED-022, OPS-052, SEC-062, TM-08, INV-15
    #[test]
    fn federation_peers_support_unix_stdio_exec_and_ssh_without_http_checks() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let valid_prod = format!(
            r#"
profile = "prod"

[[federation.peers]]
id = "p-unix"
transport = "unix"
endpoint = "unix:///run/gap/peer.sock"

[[federation.peers]]
id = "p-stdio"
transport = "stdio"
endpoint = "stdio:///usr/local/bin/gap-peer"
args = ["--stdio"]
sha256 = "{hash}"
idle_ttl_ms = 60000

[[federation.peers]]
id = "p-exec"
transport = "stdio"
endpoint = "exec:///usr/local/bin/gap-peer"
sha256 = "{hash}"

[[federation.peers]]
id = "p-ssh"
transport = "ssh"
endpoint = "ssh://ops@peer.internal:2222/usr/local/bin/gap-peer"
args = ["--mode", "stdio"]
idle_ttl_ms = 30000
ssh_identity_file = "/home/ops/.ssh/id_ed25519"
ssh_known_hosts_file = "/home/ops/.ssh/known_hosts"

[[federation.peers]]
id = "p-grpc"
endpoint = "https://peer.internal:8443"
"#
        );
        let cfg = GapConfig::from_toml_str(&valid_prod)
            .expect("prod local/ssh/grpc federation peers must validate without http:// error");
        assert_eq!(cfg.federation.peers.len(), 5);
        assert_eq!(cfg.federation.peers[0].transport, PeerTransportKind::Unix);
        assert_eq!(cfg.federation.peers[4].transport, PeerTransportKind::Grpc);

        for (label, toml, expected_path) in [
            (
                "stdio missing sha256",
                "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/local/bin/gap-peer\"\n",
                "federation.peers[0].sha256",
            ),
            (
                "ssh leading dash option injection",
                "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"-oProxyCommand=id\"]\n",
                "federation.peers[0].args[0]",
            ),
            (
                "ssh known_hosts comma forbidden",
                "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nssh_known_hosts_file = \"/etc/kh,alt\"\n",
                "federation.peers[0].ssh_known_hosts_file",
            ),
            (
                "unix rejects args",
                "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\ntransport = \"unix\"\nendpoint = \"unix:///run/gap.sock\"\nargs = [\"--x\"]\n",
                "federation.peers[0].args",
            ),
            (
                "grpc rejects local fields",
                "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\nendpoint = \"https://peer.internal:8443\"\nidle_ttl_ms = 5000\n",
                "federation.peers[0].idle_ttl_ms",
            ),
        ] {
            let err = GapConfig::from_toml_str(toml).expect_err(label);
            assert!(
                matches!(err, ConfigError::InvalidEntry { ref path, .. } if path == expected_path),
                "{label}: expected {expected_path}, got {err:?}"
            );
        }

        let canary = "FED_PEER_CANARY_445566";
        let err = GapConfig::from_toml_str(&format!(
            "profile = \"prod\"\n[[federation.peers]]\nid = \"p1\"\ntransport = \"ssh\"\nendpoint = \"ssh://ops:{canary}@peer.internal/usr/bin/gap\"\n"
        ))
        .expect_err("embedded ssh password must fail")
        .to_string();
        assert!(!err.contains(canary), "error leaked canary: {err}");
    }

    // spec: PROF-005
    #[test]
    fn prod_rejects_fleet_introspection_without_mtls_or_ipc() {
        let err = GapConfig::from_toml_str(
            r#"
profile = "prod"

[a2a]
runtime_profile = "enterprise"

[a2a.fleet_introspection]
enabled = true
require_mtls_or_ipc = false
"#,
        )
        .expect_err("prod must reject require_mtls_or_ipc = false when enabled = true");
        assert!(
            matches!(
                err,
                ConfigError::Validation {
                    field: "a2a.fleet_introspection.require_mtls_or_ipc",
                    ..
                }
            ),
            "unexpected error: {err:?}"
        );
    }
}
