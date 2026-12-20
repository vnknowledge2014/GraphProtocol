//! `[embeddings]` universal local and cloud embedding provider configuration (`ADR-045`,
//! `RTE-007`, `RTE-008`, `RTE-009`, `ING-039`, `SEC-041`, `SEC-112`, `INV-15`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::branches::{has_embedded_userinfo, is_http_url};
use super::{ConfigError, PqcTlsMode, SecretRef, check_range, validate_local_cidr_for};

/// Default embedding model identifier (`ADR-010`, `RTE-002`).
pub const DEFAULT_EMBEDDING_MODEL: &str = "bge-small-en-v1.5";

/// Embedding model runtime or wire dialect configured under `[embeddings]` (`RTE-007`, `ADR-045`).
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
#[serde(rename_all = "snake_case")]
pub enum EmbeddingProviderKind {
    /// Dense embeddings disabled; discovery runs purely lexical BM25 (`INV-17`, default).
    #[default]
    Disabled,
    /// Pure-Rust in-process SafeTensors encoder or built-in deterministic `bge-small-en-v1.5` (`SEC-102`).
    InProcess,
    /// OpenAI-compatible `POST .../embeddings` endpoint (Ollama `/v1`, vLLM, TEI, `llama.cpp`, OpenAI, Azure, Voyage, Jina, Mistral, OpenRouter).
    #[serde(rename = "openai_compatible")]
    OpenAiCompatible,
    /// Native Ollama `POST .../api/embed` endpoint.
    Ollama,
    /// Native Google Gemini `POST .../models/{model}:batchEmbedContents` endpoint.
    Gemini,
    /// Native Cohere `POST .../v2/embed` endpoint.
    Cohere,
}

impl EmbeddingProviderKind {
    /// Returns `true` if this provider communicates over HTTP(S) and therefore requires `endpoint`.
    #[must_use]
    pub const fn is_http(self) -> bool {
        matches!(
            self,
            Self::OpenAiCompatible | Self::Ollama | Self::Gemini | Self::Cohere
        )
    }
}

/// HTTP authentication header format for outbound embedding requests (`RTE-007`, `ING-039`).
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
#[serde(rename_all = "snake_case")]
pub enum EmbeddingAuthHeaderKind {
    /// Standard `Authorization: Bearer <secret>` header (default).
    #[default]
    Bearer,
    /// Azure OpenAI `api-key: <secret>` header.
    ApiKey,
    /// Google Gemini `x-goog-api-key: <secret>` header.
    XGoogApiKey,
}

/// Token pooling strategy for in-process Transformer embedding models (`RTE-007`, `ADR-045`).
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
#[serde(rename_all = "snake_case")]
pub enum EmbeddingPoolingKind {
    /// Use the pooling strategy registered for the resolved model preset (default).
    #[default]
    ModelDefault,
    /// Attention-masked mean pooling across sequence tokens.
    Mean,
    /// First-token (`[CLS]`) representation pooling.
    Cls,
    /// Last non-padding token pooling (used by decoder-style embedders such as Qwen3-Embedding).
    LastToken,
}

/// `[embeddings]` universal local and cloud embedding provider configuration (`ADR-045`,
/// `RTE-007`, `RTE-008`, `RTE-009`, `ING-039`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EmbeddingsConfig {
    /// Selected embedding runtime or HTTP wire dialect (`disabled` by default per `INV-17`).
    pub provider: EmbeddingProviderKind,
    /// Embedding model identifier (preset name or arbitrary custom model ID; default `"bge-small-en-v1.5"`).
    pub model: String,
    /// Optional explicit output dimension override for custom models (`> 0`, `RTE-008`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dimension: Option<usize>,
    /// Optional Matryoshka (MRL) prefix truncation dimension (`1..=dimension`, `RTE-008`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncate_dimensions: Option<usize>,
    /// L2-normalize vectors after truncation/encoding (`true` default, `RTE-008`).
    pub normalize_l2: bool,
    /// Optional asymmetric prefix prepended to search queries (`Embedder::embed_queries`, `RTE-007`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_prefix: Option<String>,
    /// Optional asymmetric prefix prepended to indexed passages (`Embedder::embed`, `RTE-007`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passage_prefix: Option<String>,
    /// Pooling strategy for `in_process` Transformer encoders (`model_default` default, `RTE-007`).
    pub pooling: EmbeddingPoolingKind,
    /// HTTP(S) base or full endpoint URL (required for `openai_compatible`, `ollama`, `gemini`, `cohere`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// External credential reference for provider authentication (`INV-15`, `SEC-041`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_secret: Option<SecretRef>,
    /// Authentication header format (`bearer`, `api_key`, or `x_goog_api_key`, `RTE-007`).
    pub auth_header: EmbeddingAuthHeaderKind,
    /// Optional API version query/header parameter (e.g. Azure OpenAI `api-version`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    /// Extra custom HTTP headers appended to outbound embedding requests (reserved auth/framing headers forbidden).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Explicit opt-in required before sending element or query text to `Cloud`-classified IPs (`false` default, `ING-039`).
    pub allow_cloud_embeddings: bool,
    /// Additional loopback/private IPv4 or IPv6 CIDR prefixes treated as `Local` endpoints (`ING-039`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_cidrs: Vec<String>,
    /// Permit cleartext `http://` for non-loopback `Local` endpoints (`false` default, `ING-039`).
    pub allow_insecure_http: bool,
    /// Optional custom PEM CA certificate path for outbound embedding HTTPS (`ING-039`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<PathBuf>,
    /// Optional post-quantum TLS 1.3 mode override for outbound embedding HTTPS (`SEC-112`, `ING-039`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_tls_mode: Option<PqcTlsMode>,
    /// Per-request control-plane batch embedding timeout in milliseconds (`50..=120_000`, default `5_000`, `ING-039`).
    pub timeout_ms: u64,
    /// Per-query discovery-plane embedding preemption timeout in milliseconds (`10..=10_000`, default `150`, `RTE-009`).
    pub discovery_timeout_ms: u64,
    /// Maximum texts sent per upstream embedding batch call (`1..=512`, default `64`, `RTE-007`).
    pub batch_size: usize,
    /// Maximum concurrent in-flight embedding calls (`>= 1`, default `4`, `RTE-009`).
    pub max_concurrency: usize,
    /// Bounded LRU query embedding cache capacity (`0` disables caching; default `4_096`, `RTE-009`).
    pub cache_entries: usize,
    /// Query embedding cache TTL in seconds (default `600`, `RTE-009`).
    pub cache_ttl_secs: u64,
    /// Optional path to local `.safetensors` model weights for `in_process` provider (`SEC-102`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weights_path: Option<PathBuf>,
    /// Optional path to local HuggingFace `tokenizer.json` for `in_process` provider (`SEC-102`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokenizer_path: Option<PathBuf>,
}

impl Default for EmbeddingsConfig {
    fn default() -> Self {
        Self {
            provider: EmbeddingProviderKind::Disabled,
            model: DEFAULT_EMBEDDING_MODEL.to_owned(),
            dimension: None,
            truncate_dimensions: None,
            normalize_l2: true,
            query_prefix: None,
            passage_prefix: None,
            pooling: EmbeddingPoolingKind::ModelDefault,
            endpoint: None,
            api_key_secret: None,
            auth_header: EmbeddingAuthHeaderKind::Bearer,
            api_version: None,
            headers: BTreeMap::new(),
            allow_cloud_embeddings: false,
            local_cidrs: Vec::new(),
            allow_insecure_http: false,
            ca_cert_path: None,
            pqc_tls_mode: None,
            timeout_ms: 5_000,
            discovery_timeout_ms: 150,
            batch_size: 64,
            max_concurrency: 4,
            cache_entries: 4_096,
            cache_ttl_secs: 600,
            weights_path: None,
            tokenizer_path: None,
        }
    }
}

pub(super) fn validate_embeddings_config(cfg: &EmbeddingsConfig) -> Result<(), ConfigError> {
    if cfg.model.trim().is_empty() || cfg.model.chars().any(char::is_control) {
        return Err(ConfigError::Validation {
            field: "embeddings.model",
            reason: "must be a non-empty model identifier without control characters (`RTE-007`)"
                .to_owned(),
        });
    }

    if let Some(ep) = &cfg.endpoint
        && (!is_http_url(ep) || has_embedded_userinfo(ep) || ep.chars().any(char::is_control))
    {
        return Err(ConfigError::Validation {
            field: "embeddings.endpoint",
            reason: "must be a valid http:// or https:// URL without embedded credentials or control characters (`ING-039`, `INV-15`)".to_owned(),
        });
    }

    if cfg.provider.is_http()
        && cfg
            .endpoint
            .as_deref()
            .is_none_or(|ep| ep.trim().is_empty())
    {
        return Err(ConfigError::Validation {
            field: "embeddings.endpoint",
            reason: "`embeddings.endpoint` is required for HTTP providers (`openai_compatible`, `ollama`, `gemini`, `cohere`) (`RTE-007`, `ING-039`)".to_owned(),
        });
    }

    if cfg.dimension == Some(0) {
        return Err(ConfigError::Validation {
            field: "embeddings.dimension",
            reason: "must be > 0 (`RTE-008`)".to_owned(),
        });
    }

    if cfg.truncate_dimensions == Some(0) {
        return Err(ConfigError::Validation {
            field: "embeddings.truncate_dimensions",
            reason: "must be > 0 (`RTE-008`)".to_owned(),
        });
    }

    if let (Some(dim), Some(trunc)) = (cfg.dimension, cfg.truncate_dimensions)
        && trunc > dim
    {
        return Err(ConfigError::Validation {
            field: "embeddings.truncate_dimensions",
            reason: format!(
                "truncate_dimensions ({trunc}) must be <= dimension ({dim}) (`RTE-008`)"
            ),
        });
    }

    if let Some(ver) = &cfg.api_version
        && (ver.trim().is_empty() || ver.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(ConfigError::Validation {
            field: "embeddings.api_version",
            reason:
                "must be a non-empty version token without whitespace or control characters (`RTE-007`)"
                    .to_owned(),
        });
    }

    check_range("embeddings.batch_size", cfg.batch_size, 1, 512)?;
    check_range("embeddings.timeout_ms", cfg.timeout_ms, 50, 120_000)?;
    check_range(
        "embeddings.discovery_timeout_ms",
        cfg.discovery_timeout_ms,
        10,
        10_000,
    )?;

    if cfg.max_concurrency < 1 {
        return Err(ConfigError::Validation {
            field: "embeddings.max_concurrency",
            reason: "must be >= 1 (`RTE-009`)".to_owned(),
        });
    }

    for (name, value) in &cfg.headers {
        validate_embedding_header(name, value)?;
    }

    for cidr in &cfg.local_cidrs {
        validate_local_cidr_for("embeddings.local_cidrs", cidr)?;
    }

    if let Some(p) = &cfg.ca_cert_path {
        if p.as_os_str().is_empty() {
            return Err(ConfigError::Validation {
                field: "embeddings.ca_cert_path",
                reason: "path must not be empty (`ING-039`)".to_owned(),
            });
        }
        if super::path_has_parent_dir_or_nul(p) {
            return Err(ConfigError::Validation {
                field: "embeddings.ca_cert_path",
                reason: "path must not contain `..` traversal or NUL bytes (`ING-039`)".to_owned(),
            });
        }
    }
    if let Some(p) = &cfg.weights_path {
        if p.as_os_str().is_empty() {
            return Err(ConfigError::Validation {
                field: "embeddings.weights_path",
                reason: "path must not be empty (`RTE-007`)".to_owned(),
            });
        }
        if super::path_has_parent_dir_or_nul(p) {
            return Err(ConfigError::Validation {
                field: "embeddings.weights_path",
                reason: "path must not contain `..` traversal or NUL bytes (`RTE-007`)".to_owned(),
            });
        }
    }
    if let Some(p) = &cfg.tokenizer_path {
        if p.as_os_str().is_empty() {
            return Err(ConfigError::Validation {
                field: "embeddings.tokenizer_path",
                reason: "path must not be empty (`RTE-007`)".to_owned(),
            });
        }
        if super::path_has_parent_dir_or_nul(p) {
            return Err(ConfigError::Validation {
                field: "embeddings.tokenizer_path",
                reason: "path must not contain `..` traversal or NUL bytes (`RTE-007`)".to_owned(),
            });
        }
    }

    Ok(())
}

fn validate_embedding_header(name: &str, value: &str) -> Result<(), ConfigError> {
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
            field: "embeddings.headers",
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
            | "x-goog-api-key"
            | "host"
            | "content-length"
            | "content-type"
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
            field: "embeddings.headers",
            reason: format!(
                "reserved embedding header name `{name}` is forbidden (`ING-039`, `INV-15`)"
            ),
        });
    }
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(ConfigError::Validation {
            field: "embeddings.headers",
            reason: format!("header value for `{name}` contains forbidden control characters"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GapConfig;

    // spec: RTE-007, RTE-008, RTE-009, ING-039, INV-15
    #[test]
    fn embeddings_config_defaults_wire_names_and_env_overrides() {
        let defaults = GapConfig::from_toml_str("").expect("default config validates");
        let emb = &defaults.embeddings;
        assert_eq!(emb.provider, EmbeddingProviderKind::Disabled);
        assert_eq!(emb.model, "bge-small-en-v1.5");
        assert_eq!(emb.dimension, None);
        assert_eq!(emb.truncate_dimensions, None);
        assert!(emb.normalize_l2);
        assert_eq!(emb.query_prefix, None);
        assert_eq!(emb.passage_prefix, None);
        assert_eq!(emb.pooling, EmbeddingPoolingKind::ModelDefault);
        assert_eq!(emb.endpoint, None);
        assert_eq!(emb.api_key_secret, None);
        assert_eq!(emb.auth_header, EmbeddingAuthHeaderKind::Bearer);
        assert_eq!(emb.api_version, None);
        assert!(emb.headers.is_empty());
        assert!(!emb.allow_cloud_embeddings);
        assert!(emb.local_cidrs.is_empty());
        assert!(!emb.allow_insecure_http);
        assert_eq!(emb.ca_cert_path, None);
        assert_eq!(emb.pqc_tls_mode, None);
        assert_eq!(emb.timeout_ms, 5_000);
        assert_eq!(emb.discovery_timeout_ms, 150);
        assert_eq!(emb.batch_size, 64);
        assert_eq!(emb.max_concurrency, 4);
        assert_eq!(emb.cache_entries, 4_096);
        assert_eq!(emb.cache_ttl_secs, 600);
        assert_eq!(emb.weights_path, None);
        assert_eq!(emb.tokenizer_path, None);

        // Verify snake_case wire spellings including OpenAiCompatible -> "openai_compatible".
        assert_eq!(
            serde_json::to_string(&EmbeddingProviderKind::OpenAiCompatible).expect("serialize"),
            "\"openai_compatible\""
        );
        assert_eq!(
            serde_json::to_string(&EmbeddingAuthHeaderKind::XGoogApiKey).expect("serialize"),
            "\"x_goog_api_key\""
        );
        assert_eq!(
            serde_json::to_string(&EmbeddingPoolingKind::LastToken).expect("serialize"),
            "\"last_token\""
        );

        let overridden = GapConfig::from_toml_and_env(
            r#"
[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "text-embedding-3-large"
auth_header = "api_key"
api_version = "2024-10-21"
api_key_secret = "env://OPENAI_API_KEY"
pooling = "last_token"
query_prefix = "query: "
passage_prefix = "passage: "
pqc_tls_mode = "strict_pqc_only"
local_cidrs = ["10.20.0.0/16", "fd12:3456:789a::/48"]
ca_cert_path = "/etc/gap/ca.pem"
weights_path = "models/bge/model.safetensors"
tokenizer_path = "models/bge/tokenizer.json"

[embeddings.headers]
x-tenant-route = "search-v1"
"#,
            [
                ("GAP_EMBEDDINGS__DIMENSION", "3072"),
                ("GAP_EMBEDDINGS__TRUNCATE_DIMENSIONS", "1024"),
                ("GAP_EMBEDDINGS__NORMALIZE_L2", "false"),
                ("GAP_EMBEDDINGS__ALLOW_CLOUD_EMBEDDINGS", "true"),
                ("GAP_EMBEDDINGS__ALLOW_INSECURE_HTTP", "true"),
                ("GAP_EMBEDDINGS__TIMEOUT_MS", "15000"),
                ("GAP_EMBEDDINGS__DISCOVERY_TIMEOUT_MS", "350"),
                ("GAP_EMBEDDINGS__BATCH_SIZE", "128"),
                ("GAP_EMBEDDINGS__MAX_CONCURRENCY", "8"),
                ("GAP_EMBEDDINGS__CACHE_ENTRIES", "8192"),
                ("GAP_EMBEDDINGS__CACHE_TTL_SECS", "1200"),
            ],
        )
        .expect("env overrides on [embeddings] parse and validate");

        let e = &overridden.embeddings;
        assert_eq!(e.provider, EmbeddingProviderKind::OpenAiCompatible);
        assert_eq!(e.auth_header, EmbeddingAuthHeaderKind::ApiKey);
        assert_eq!(e.pooling, EmbeddingPoolingKind::LastToken);
        assert_eq!(e.dimension, Some(3072));
        assert_eq!(e.truncate_dimensions, Some(1024));
        assert!(!e.normalize_l2);
        assert!(e.allow_cloud_embeddings);
        assert!(e.allow_insecure_http);
        assert_eq!(e.pqc_tls_mode, Some(PqcTlsMode::StrictPqcOnly));
        assert_eq!(e.timeout_ms, 15_000);
        assert_eq!(e.discovery_timeout_ms, 350);
        assert_eq!(e.batch_size, 128);
        assert_eq!(e.max_concurrency, 8);
        assert_eq!(e.cache_entries, 8_192);
        assert_eq!(e.cache_ttl_secs, 1_200);
        assert_eq!(
            e.headers.get("x-tenant-route").map(String::as_str),
            Some("search-v1")
        );

        // Verify all 5 non-disabled dialects parse cleanly.
        for toml in [
            "[embeddings]\nprovider = \"in_process\"\nmodel = \"bge-small-en-v1.5\"\n",
            "[embeddings]\nprovider = \"ollama\"\nendpoint = \"http://127.0.0.1:11434/api/embed\"\nmodel = \"bge-m3\"\ntruncate_dimensions = 512\n",
            "[embeddings]\nprovider = \"gemini\"\nendpoint = \"https://generativelanguage.googleapis.com/v1beta\"\nmodel = \"gemini-embedding-001\"\nauth_header = \"x_goog_api_key\"\napi_key_secret = \"env://GEMINI_API_KEY\"\nallow_cloud_embeddings = true\n",
            "[embeddings]\nprovider = \"cohere\"\nendpoint = \"https://api.cohere.com/v2/embed\"\nmodel = \"embed-v4.0\"\napi_key_secret = \"env://COHERE_API_KEY\"\nallow_cloud_embeddings = true\n",
        ] {
            GapConfig::from_toml_str(toml).expect("valid dialect config must pass");
        }

        // Inline API key secrets must fail without echoing the secret (INV-15).
        let canary = "sk-embed-inline-canary-secret";
        let err = GapConfig::from_toml_str(&format!(
            "[embeddings]\nprovider = \"openai_compatible\"\nendpoint = \"https://api.openai.com/v1\"\napi_key_secret = \"{canary}\"\n"
        ))
        .expect_err("inline secret must fail");
        assert!(!err.to_string().contains(canary));
    }

    // spec: RTE-007, RTE-008, RTE-009, ING-039
    #[test]
    fn embeddings_config_validation_rejects_bad_endpoints_dimensions_ranges_headers_and_cidrs() {
        for (label, toml, expected_field) in [
            (
                "empty model",
                "[embeddings]\nmodel = \"   \"\n",
                "embeddings.model",
            ),
            (
                "model control char",
                "[embeddings]\nmodel = \"bge\\nmodel\"\n",
                "embeddings.model",
            ),
            (
                "openai_compatible missing endpoint",
                "[embeddings]\nprovider = \"openai_compatible\"\n",
                "embeddings.endpoint",
            ),
            (
                "ollama missing endpoint",
                "[embeddings]\nprovider = \"ollama\"\n",
                "embeddings.endpoint",
            ),
            (
                "gemini missing endpoint",
                "[embeddings]\nprovider = \"gemini\"\n",
                "embeddings.endpoint",
            ),
            (
                "cohere missing endpoint",
                "[embeddings]\nprovider = \"cohere\"\n",
                "embeddings.endpoint",
            ),
            (
                "non-http endpoint scheme",
                "[embeddings]\nprovider = \"ollama\"\nendpoint = \"ftp://127.0.0.1:11434\"\n",
                "embeddings.endpoint",
            ),
            (
                "embedded url userinfo",
                "[embeddings]\nprovider = \"openai_compatible\"\nendpoint = \"https://user:pass@api.openai.com/v1\"\n",
                "embeddings.endpoint",
            ),
            (
                "endpoint control char",
                "[embeddings]\nprovider = \"ollama\"\nendpoint = \"http://127.0.0.1:11434/api\\nembed\"\n",
                "embeddings.endpoint",
            ),
            (
                "dimension zero",
                "[embeddings]\ndimension = 0\n",
                "embeddings.dimension",
            ),
            (
                "truncate_dimensions zero",
                "[embeddings]\ntruncate_dimensions = 0\n",
                "embeddings.truncate_dimensions",
            ),
            (
                "truncate_dimensions exceeds dimension",
                "[embeddings]\ndimension = 384\ntruncate_dimensions = 512\n",
                "embeddings.truncate_dimensions",
            ),
            (
                "batch_size zero",
                "[embeddings]\nbatch_size = 0\n",
                "embeddings.batch_size",
            ),
            (
                "batch_size over 512",
                "[embeddings]\nbatch_size = 513\n",
                "embeddings.batch_size",
            ),
            (
                "timeout_ms below 50",
                "[embeddings]\ntimeout_ms = 49\n",
                "embeddings.timeout_ms",
            ),
            (
                "timeout_ms above 120000",
                "[embeddings]\ntimeout_ms = 120001\n",
                "embeddings.timeout_ms",
            ),
            (
                "discovery_timeout_ms below 10",
                "[embeddings]\ndiscovery_timeout_ms = 9\n",
                "embeddings.discovery_timeout_ms",
            ),
            (
                "discovery_timeout_ms above 10000",
                "[embeddings]\ndiscovery_timeout_ms = 10001\n",
                "embeddings.discovery_timeout_ms",
            ),
            (
                "max_concurrency zero",
                "[embeddings]\nmax_concurrency = 0\n",
                "embeddings.max_concurrency",
            ),
            (
                "api_version whitespace",
                "[embeddings]\napi_version = \"2024 10\"\n",
                "embeddings.api_version",
            ),
        ] {
            let err = GapConfig::from_toml_str(toml)
                .expect_err(&format!("case `{label}` must fail validation"));
            assert!(
                matches!(err, ConfigError::Validation { field, .. } if field == expected_field),
                "case `{label}` expected field `{expected_field}`, got {err:?}"
            );
        }

        // Reserved and malformed headers must be rejected.
        for bad_header in [
            "Authorization",
            "authorization",
            "X-API-Key",
            "api-key",
            "x-goog-api-key",
            "Host",
            "Content-Length",
            "Content-Type",
            "Transfer-Encoding",
            "Cookie",
            "Proxy-Authorization",
            "bad header",
            "",
        ] {
            let toml = format!("[embeddings.headers]\n\"{bad_header}\" = \"value\"\n");
            let err = GapConfig::from_toml_str(&toml)
                .expect_err(&format!("reserved/bad header `{bad_header}` must fail"));
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "embeddings.headers",
                    ..
                }
            ));
        }

        for bad_val in ["ok\\r\\nInjected: 1", "line\\nbreak", "nul\\u0000byte"] {
            let toml = format!("[embeddings.headers]\nx-custom = \"{bad_val}\"\n");
            let err = GapConfig::from_toml_str(&toml)
                .expect_err(&format!("header control char `{bad_val}` must fail"));
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "embeddings.headers",
                    ..
                }
            ));
        }

        // Unsafe local_cidrs (IMDS, link-local, public, unspecified) must be rejected.
        for bad_cidr in ["169.254.169.254/32", "8.8.8.8/32", "0.0.0.0/0", "fe80::/10"] {
            let toml = format!("[embeddings]\nlocal_cidrs = [\"{bad_cidr}\"]\n");
            let err = GapConfig::from_toml_str(&toml)
                .expect_err(&format!("unsafe local_cidr `{bad_cidr}` must fail"));
            assert!(matches!(
                err,
                ConfigError::Validation {
                    field: "embeddings.local_cidrs",
                    ..
                }
            ));
        }
    }
}
