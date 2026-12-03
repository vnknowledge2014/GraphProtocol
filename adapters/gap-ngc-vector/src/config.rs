//! Configuration types for `gap-ngc-vector` (`VEC-001`..`VEC-012`).

use std::collections::BTreeMap;
use std::time::Duration;

use gap_core::config::{BranchAuthKind, BranchAuthSpec, VectorBackendKind, VectorBranchSpec};
use gap_core::snapshot::TrustTier;
use thiserror::Error;

/// Supported external vector store backend implementations (`VEC-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    /// Qdrant vector database (REST/HTTP).
    Qdrant,
    /// PostgreSQL `pgvector` extension (pure-Rust PGv3 TCP).
    Pgvector,
    /// Chroma v2 HTTP vector store.
    Chroma,
}

impl BackendKind {
    /// Lowercase canonical backend identifier advertised in `meta.node_categories` and annotations (`VEC-003`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qdrant => "qdrant",
            Self::Pgvector => "pgvector",
            Self::Chroma => "chroma",
        }
    }
}

impl From<VectorBackendKind> for BackendKind {
    fn from(kind: VectorBackendKind) -> Self {
        match kind {
            VectorBackendKind::Qdrant => Self::Qdrant,
            VectorBackendKind::Pgvector => Self::Pgvector,
            VectorBackendKind::Chroma => Self::Chroma,
        }
    }
}

/// Vector similarity distance metric (`VEC-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DistanceMetric {
    /// Cosine similarity / distance (`<=>`).
    #[default]
    Cosine,
    /// Inner / dot product (`<#>`).
    Dot,
    /// L2 / Euclidean distance (`<->`).
    Euclidean,
}

impl DistanceMetric {
    /// GraphQL SDL enum variant name (`COSINE | DOT | EUCLIDEAN`).
    #[must_use]
    pub const fn as_sdl(self) -> &'static str {
        match self {
            Self::Cosine => "COSINE",
            Self::Dot => "DOT",
            Self::Euclidean => "EUCLIDEAN",
        }
    }

    /// Qdrant distance enum string.
    #[must_use]
    pub const fn qdrant_name(self) -> &'static str {
        match self {
            Self::Cosine => "Cosine",
            Self::Dot => "Dot",
            Self::Euclidean => "Euclid",
        }
    }

    /// Chroma `hnsw:space` metadata string.
    #[must_use]
    pub const fn chroma_space(self) -> &'static str {
        match self {
            Self::Cosine => "cosine",
            Self::Dot => "ip",
            Self::Euclidean => "l2",
        }
    }

    /// PostgreSQL `pgvector` distance operator.
    #[must_use]
    pub const fn pg_operator(self) -> &'static str {
        match self {
            Self::Cosine => "<=>",
            Self::Dot => "<#>",
            Self::Euclidean => "<->",
        }
    }

    /// Parses backend-reported distance strings (Qdrant / Chroma / GraphQL) into [`DistanceMetric`].
    #[must_use]
    pub fn from_backend_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cosine" => Some(Self::Cosine),
            "dot" | "ip" | "inner_product" => Some(Self::Dot),
            "euclid" | "euclidean" | "l2" => Some(Self::Euclidean),
            _ => None,
        }
    }
}

/// Metadata field types allowed in `space.metadata_schema` (`VEC-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetadataFieldType {
    /// UTF-8 string value.
    String,
    /// Signed 64-bit integer value.
    Integer,
    /// IEEE-754 floating point value.
    Float,
    /// Boolean value.
    Boolean,
    /// Array of strings.
    StringArray,
    /// Arbitrary structured JSON metadata (equality / containment only).
    Json,
}

/// Configuration for a single embedding space / collection (`VEC-005`, `VEC-008`, `VEC-009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceConfig {
    /// Logical GAP embedding space name (used in GraphQL `space` argument and Cedar `EmbeddingSpace`).
    pub name: String,
    /// Physical backend collection or table name (if empty, derived from `name` and backend prefix).
    pub collection: String,
    /// Required vector dimensionality (`vector.len() == dimension`, `VEC-005`).
    pub dimension: usize,
    /// Distance metric configured for the space.
    pub metric: DistanceMetric,
    /// Allow-listed metadata fields permitted in `MetadataFilter` and `QueryRequest.predicate` (`VEC-009`).
    pub metadata_schema: BTreeMap<String, MetadataFieldType>,
    /// Whether the backend index natively supports pre-ANN filtering (`VEC-008`).
    /// When `false`, filtered searches fail closed with `FAILED_PRECONDITION`.
    pub prefilter_supported: bool,
    /// Data classification tag (e.g., `"normal"`, `"confidential"`).
    pub classification: String,
    /// Whether this space supports server-side `searchByText` (`VEC-006`).
    pub supports_text_search: bool,
}

impl SpaceConfig {
    /// Creates a [`SpaceConfig`] with `prefilter_supported = true` and `"normal"` classification.
    #[must_use]
    pub fn new(name: impl Into<String>, dimension: usize, metric: DistanceMetric) -> Self {
        Self {
            name: name.into(),
            collection: String::new(),
            dimension,
            metric,
            metadata_schema: BTreeMap::new(),
            prefilter_supported: true,
            classification: "normal".to_owned(),
            supports_text_search: false,
        }
    }

    /// Sets the explicit physical collection or table name.
    #[must_use]
    pub fn with_collection(mut self, collection: impl Into<String>) -> Self {
        self.collection = collection.into();
        self
    }

    /// Replaces the metadata field allow-list (`VEC-009`).
    #[must_use]
    pub fn with_metadata_schema(mut self, schema: BTreeMap<String, MetadataFieldType>) -> Self {
        self.metadata_schema = schema;
        self
    }

    /// Adds a single field to the metadata allow-list (`VEC-009`).
    #[must_use]
    pub fn with_metadata_field(mut self, field: impl Into<String>, ty: MetadataFieldType) -> Self {
        self.metadata_schema.insert(field.into(), ty);
        self
    }

    /// Sets whether native pre-filtering is supported for this space (`VEC-008`).
    #[must_use]
    pub const fn with_prefilter_supported(mut self, supported: bool) -> Self {
        self.prefilter_supported = supported;
        self
    }

    /// Sets the classification tag for this space.
    #[must_use]
    pub fn with_classification(mut self, classification: impl Into<String>) -> Self {
        self.classification = classification.into();
        self
    }

    /// Marks whether this space supports upstream server-side text search (`VEC-006`).
    #[must_use]
    pub const fn with_text_search(mut self, supported: bool) -> Self {
        self.supports_text_search = supported;
        self
    }

    /// Resolves the physical backend collection/table name for `backend`.
    #[must_use]
    pub fn effective_collection(&self, backend: BackendKind, pg_prefix: &str) -> String {
        if !self.collection.is_empty() {
            return self.collection.clone();
        }
        match backend {
            BackendKind::Pgvector => {
                if self.name.starts_with(pg_prefix) {
                    self.name.clone()
                } else {
                    format!("{pg_prefix}{}", self.name)
                }
            }
            BackendKind::Qdrant | BackendKind::Chroma => self.name.clone(),
        }
    }
}

/// Upstream authentication configuration resolved from [`gap_sec::vault::Vault`] (`VEC-010`, `INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VectorAuthConfig {
    /// Authentication scheme (`none`, `bearer`, `api_key`).
    pub kind: BranchAuthKind,
    /// Logical Vault secret key or `SecretRef` string (`env://...`, `file:///...`, `secret://...`).
    pub secret_key: Option<String>,
    /// Header name for [`BranchAuthKind::ApiKey`] (defaults to `api-key` for Qdrant, `x-chroma-token` for Chroma).
    pub header_name: Option<String>,
}

impl VectorAuthConfig {
    /// Converts a [`BranchAuthSpec`] into [`VectorAuthConfig`].
    #[must_use]
    pub fn from_branch_auth(auth: &BranchAuthSpec) -> Self {
        Self {
            kind: auth.kind,
            secret_key: auth.secret.as_ref().map(ToString::to_string),
            header_name: auth.name.clone(),
        }
    }
}

/// Validation failure returned when constructing [`VectorConfig`] or a backend driver.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VectorConfigError {
    /// Required configuration field was empty or malformed.
    #[error("invalid vector connector configuration `{field}`: {reason}")]
    Invalid {
        /// Offending field name.
        field: &'static str,
        /// Redacted reason.
        reason: String,
    },
}

/// Complete configuration for [`crate::connector::VectorConnector`] (`VEC-001`..`VEC-012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorConfig {
    /// Stable connector identifier advertised in `Describe`.
    pub connector_id: String,
    /// Connector semantic version advertised in `Describe`.
    pub connector_version: String,
    /// Target vector store backend (`qdrant`, `pgvector`, or `chroma`).
    pub backend: BackendKind,
    /// Endpoint URL or PostgreSQL DSN (without embedded credentials, `INV-15`).
    pub endpoint: String,
    /// Allow cleartext `http://` to loopback hosts (never bypasses metadata/private IP SSRF rules).
    pub allow_insecure: bool,
    /// Explicit `EgressGuard` host/CIDR allow-list (`VEC-010`).
    pub egress_allow: Vec<String>,
    /// Branch trust tier (`T1` default for vector branches, `VEC-011`).
    pub trust_tier: TrustTier,
    /// Maximum concurrent in-flight connector RPCs (`>= 1`, `NGC-071`).
    pub max_in_flight: u32,
    /// Maximum `topK` page size (`>= 1`, default `100`, `VEC-005`).
    pub max_page_size: u32,
    /// Maximum `foreach` batch size (`>= 1`, default `64`, `VEC-007`).
    pub max_batch_size: u32,
    /// Maximum serialized row bytes emitted in a `Query` response (`4 MiB` default, `VEC-012`).
    pub max_response_bytes: u64,
    /// Hard cap on raw upstream HTTP response body bytes (`16 MiB` default).
    pub max_upstream_body_bytes: usize,
    /// Per-attempt upstream request timeout (`30s` default).
    pub request_timeout: Duration,
    /// Declared embedding space catalog (`VEC-005`).
    pub spaces: BTreeMap<String, SpaceConfig>,
    /// Upstream backend credential configuration (`VEC-010`).
    pub auth: VectorAuthConfig,
    /// Chroma v2 tenant path segment (default `"default_tenant"`).
    pub chroma_tenant: String,
    /// Chroma v2 database path segment (default `"default_database"`).
    pub chroma_database: String,
    /// PostgreSQL table name prefix (`"vec_"` default).
    pub pg_table_prefix: String,
    /// Whether `searchByText` is advertised in `Describe` SDL (`VEC-006`).
    pub expose_search_by_text: bool,
    /// Whether a non-empty `CallContext.tenant_id` is strictly required (`INV-09`).
    pub require_tenant_id: bool,
    /// Optional TLS CA secret reference (`INV-15`).
    pub tls_ca_secret: Option<String>,
    /// Optional client TLS certificate secret reference (`INV-15`).
    pub tls_cert_secret: Option<String>,
    /// Optional client TLS private key secret reference (`INV-15`).
    pub tls_key_secret: Option<String>,
}

impl VectorConfig {
    /// Creates a [`VectorConfig`] with conservative production defaults (`allow_insecure = false`).
    #[must_use]
    pub fn new(
        connector_id: impl Into<String>,
        backend: BackendKind,
        endpoint: impl Into<String>,
    ) -> Self {
        Self {
            connector_id: connector_id.into(),
            connector_version: env!("CARGO_PKG_VERSION").to_owned(),
            backend,
            endpoint: endpoint.into(),
            allow_insecure: false,
            egress_allow: Vec::new(),
            trust_tier: TrustTier::T1,
            max_in_flight: 64,
            max_page_size: 100,
            max_batch_size: 64,
            max_response_bytes: 4 * 1024 * 1024,
            max_upstream_body_bytes: 16 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            spaces: BTreeMap::new(),
            auth: VectorAuthConfig::default(),
            chroma_tenant: "default_tenant".to_owned(),
            chroma_database: "default_database".to_owned(),
            pg_table_prefix: "vec_".to_owned(),
            expose_search_by_text: false,
            require_tenant_id: true,
            tls_ca_secret: None,
            tls_cert_secret: None,
            tls_key_secret: None,
        }
    }

    /// Builds a [`VectorConfig`] from a `gap.toml` [`VectorBranchSpec`] (`OPS-001`, `VEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`VectorConfigError`] if any field fails validation.
    pub fn from_branch_spec(
        branch_id: &str,
        spec: &VectorBranchSpec,
        trust_tier: TrustTier,
        spaces: Vec<SpaceConfig>,
    ) -> Result<Self, VectorConfigError> {
        let mut cfg = Self::new(
            branch_id,
            BackendKind::from(spec.backend),
            spec.endpoint.clone(),
        );
        cfg.allow_insecure = spec.allow_insecure;
        cfg.egress_allow = spec.egress_allow.clone();
        cfg.trust_tier = trust_tier;
        if let Some(v) = spec.max_in_flight {
            cfg.max_in_flight = v;
        }
        if let Some(v) = spec.max_page_size {
            cfg.max_page_size = v;
        }
        if let Some(v) = spec.max_batch_size {
            cfg.max_batch_size = v;
        }
        cfg.auth = VectorAuthConfig::from_branch_auth(&spec.auth);
        cfg.tls_ca_secret = spec.tls_ca_secret.as_ref().map(ToString::to_string);
        cfg.tls_cert_secret = spec.tls_cert_secret.as_ref().map(ToString::to_string);
        cfg.tls_key_secret = spec.tls_key_secret.as_ref().map(ToString::to_string);
        cfg.expose_search_by_text = spaces.iter().any(|s| s.supports_text_search)
            || (spaces.is_empty()
                && matches!(cfg.backend, BackendKind::Qdrant | BackendKind::Chroma));
        for space in spaces {
            cfg.spaces.insert(space.name.clone(), space);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Sets `allow_insecure` (builder helper).
    #[must_use]
    pub const fn with_allow_insecure(mut self, allow: bool) -> Self {
        self.allow_insecure = allow;
        self
    }

    /// Sets `egress_allow` entries (builder helper).
    #[must_use]
    pub fn with_egress_allow(mut self, allow: Vec<String>) -> Self {
        self.egress_allow = allow;
        self
    }

    /// Sets `trust_tier` (builder helper).
    #[must_use]
    pub const fn with_trust_tier(mut self, tier: TrustTier) -> Self {
        self.trust_tier = tier;
        self
    }

    /// Sets `max_in_flight` (builder helper).
    #[must_use]
    pub const fn with_max_in_flight(mut self, max: u32) -> Self {
        self.max_in_flight = max;
        self
    }

    /// Sets `max_page_size` (builder helper).
    #[must_use]
    pub const fn with_max_page_size(mut self, max: u32) -> Self {
        self.max_page_size = max;
        self
    }

    /// Sets `max_batch_size` (builder helper).
    #[must_use]
    pub const fn with_max_batch_size(mut self, max: u32) -> Self {
        self.max_batch_size = max;
        self
    }

    /// Sets `max_response_bytes` (builder helper).
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max: u64) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Sets `max_upstream_body_bytes` (builder helper).
    #[must_use]
    pub const fn with_max_upstream_body_bytes(mut self, max: usize) -> Self {
        self.max_upstream_body_bytes = max;
        self
    }

    /// Sets `request_timeout` (builder helper).
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Registers an embedding space in `spaces` (builder helper).
    #[must_use]
    pub fn with_space(mut self, space: SpaceConfig) -> Self {
        if space.supports_text_search {
            self.expose_search_by_text = true;
        }
        self.spaces.insert(space.name.clone(), space);
        self
    }

    /// Sets `auth` (builder helper).
    #[must_use]
    pub fn with_auth(mut self, auth: VectorAuthConfig) -> Self {
        self.auth = auth;
        self
    }

    /// Enables or disables advertising `searchByText` in `Describe` SDL (`VEC-006`).
    #[must_use]
    pub const fn with_expose_search_by_text(mut self, expose: bool) -> Self {
        self.expose_search_by_text = expose;
        self
    }

    /// Sets whether non-empty `tenant_id` is required on calls (`INV-09`).
    #[must_use]
    pub const fn with_require_tenant_id(mut self, require: bool) -> Self {
        self.require_tenant_id = require;
        self
    }

    /// Sets Chroma tenant and database segments.
    #[must_use]
    pub fn with_chroma_namespace(
        mut self,
        tenant: impl Into<String>,
        database: impl Into<String>,
    ) -> Self {
        self.chroma_tenant = tenant.into();
        self.chroma_database = database.into();
        self
    }

    /// Validates all structural invariants on [`VectorConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`VectorConfigError`] when any field is empty, zero, or embeds credentials.
    pub fn validate(&self) -> Result<(), VectorConfigError> {
        if self.connector_id.trim().is_empty() {
            return Err(VectorConfigError::Invalid {
                field: "connector_id",
                reason: "must not be empty".to_owned(),
            });
        }
        if self.endpoint.trim().is_empty() || self.endpoint.chars().any(char::is_whitespace) {
            return Err(VectorConfigError::Invalid {
                field: "endpoint",
                reason: "must be a non-empty URL or DSN without whitespace".to_owned(),
            });
        }
        if let Some((_, rest)) = self.endpoint.split_once("://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            if authority.contains('@') {
                return Err(VectorConfigError::Invalid {
                    field: "endpoint",
                    reason: "embedded credentials (`user:pass@`) are forbidden (INV-15)".to_owned(),
                });
            }
        }
        if self.max_in_flight == 0 {
            return Err(VectorConfigError::Invalid {
                field: "max_in_flight",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.max_page_size == 0 {
            return Err(VectorConfigError::Invalid {
                field: "max_page_size",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.max_batch_size == 0 {
            return Err(VectorConfigError::Invalid {
                field: "max_batch_size",
                reason: "must be at least 1".to_owned(),
            });
        }
        if !crate::validate::is_valid_space_segment(&self.chroma_tenant) {
            return Err(VectorConfigError::Invalid {
                field: "chroma_tenant",
                reason: "must be a non-empty [A-Za-z0-9._-] identifier without path traversal"
                    .to_owned(),
            });
        }
        if !crate::validate::is_valid_space_segment(&self.chroma_database) {
            return Err(VectorConfigError::Invalid {
                field: "chroma_database",
                reason: "must be a non-empty [A-Za-z0-9._-] identifier without path traversal"
                    .to_owned(),
            });
        }
        for space in self.spaces.values() {
            if !crate::validate::is_valid_space_segment(&space.name) {
                return Err(VectorConfigError::Invalid {
                    field: "spaces",
                    reason: "space name must be a non-empty [A-Za-z0-9._-] identifier without path traversal or leading/trailing `.`".to_owned(),
                });
            }
            if !space.collection.is_empty()
                && !crate::validate::is_valid_space_segment(&space.collection)
            {
                return Err(VectorConfigError::Invalid {
                    field: "spaces",
                    reason: format!(
                        "space `{}` collection must be a non-empty [A-Za-z0-9._-] identifier without path traversal",
                        space.name
                    ),
                });
            }
            if space.dimension == 0 {
                return Err(VectorConfigError::Invalid {
                    field: "spaces",
                    reason: format!("space `{}` dimension must be at least 1", space.name),
                });
            }
        }
        Ok(())
    }
}
