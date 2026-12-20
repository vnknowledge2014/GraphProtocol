//! Configuration types, `Vault` credential resolution, and validation for `gap-ngc-ndc` (`NDC-001`..`NDC-008`, `INV-15`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use gap_core::config::{BranchAuthKind, BranchAuthSpec, SecretRef};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::is_allowed_graphql_identifier;
use gap_net::TlsClientConfig;
use gap_ngc_sdk::connector::NgcResult;
use gap_proto::ngc::v1::SideEffectHint;
use gap_sec::crypto::Ed25519VerifyingKey;
use gap_sec::egress::{AllowRule, EgressPolicy};
use gap_sec::vault::{REDACTED_TOKEN, Redactor, SecretString, Vault};
use http::HeaderName;
use thiserror::Error;
use url::Url;

/// Hard upper bound on `max_rows` per `POST /query` (`NDC-005`, `GQL-040`).
pub const MAX_NDC_ROWS: u32 = 1_000;

/// Default `tenant_column` enforced on collections and mutations (`NDC-002`, `INV-09`).
pub const DEFAULT_TENANT_COLUMN: &str = "tenant_id";

/// Default `max_rows` limit (`<= 1_000`, `NDC-005`).
pub const DEFAULT_MAX_ROWS: u32 = MAX_NDC_ROWS;

/// Default `max_batch_size` for `foreach` `variables[]` batching (`NDC-003`).
pub const DEFAULT_MAX_BATCH_SIZE: u32 = 64;

/// Default `max_in_flight` concurrency cap (`NGC-071`).
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 64;

/// Default serialized response byte cap (`4 MiB`, `NGC-027`).
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Default raw upstream HTTP response byte cap (`16 MiB`, `ADR-033`).
pub const DEFAULT_MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default per-request timeout (`30 s`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

const FORBIDDEN_AUTH_HEADERS: &[&str] =
    &["host", "content-length", "transfer-encoding", "connection"];

/// Explicit side-effect classification allowed for NDC mutation procedures (`NDC-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NdcSideEffectLevel {
    /// Reversible mutation (may declare `@compensate`).
    Reversible,
    /// Non-reversible mutation (requires verified `ApprovalProof` before dispatch).
    Irreversible,
}

impl NdcSideEffectLevel {
    /// Converts into wire [`SideEffectHint`].
    #[must_use]
    pub const fn to_proto_hint(self) -> SideEffectHint {
        match self {
            Self::Reversible => SideEffectHint::SeReversible,
            Self::Irreversible => SideEffectHint::SeIrreversible,
        }
    }

    /// GraphQL `@sideEffect(level: ...)` enum label.
    #[must_use]
    pub const fn as_sdl_level(self) -> &'static str {
        match self {
            Self::Reversible => "REVERSIBLE",
            Self::Irreversible => "IRREVERSIBLE",
        }
    }
}

/// Outbound upstream authentication configuration for an NDC v0.2 connector (`NDC-008`, `INV-15`).
///
/// Secrets are either resolved on demand from [`Vault`] via [`SecretRef`] or held inside
/// zeroize-on-drop [`SecretString`] wrappers, and are always registered with the shared
/// [`Redactor`] prior to outbound use (`SEC-041`). Caller bearer tokens are never forwarded.
#[derive(Default, PartialEq, Eq)]
pub enum NdcAuthConfig {
    /// No upstream authentication headers.
    #[default]
    None,
    /// `Authorization: Bearer <secret>` resolved from [`Vault`] (`env://`, `file:///`, `secret://`, or key).
    BearerSecretRef {
        /// Logical Vault secret reference or key.
        secret_ref: String,
    },
    /// Custom header (`<header_name>: <secret>`) resolved from [`Vault`].
    HeaderSecretRef {
        /// Target HTTP header name (e.g. `x-hasura-ndc-key`).
        header_name: String,
        /// Logical Vault secret reference or key.
        secret_ref: String,
    },
    /// Static bearer token wrapped in [`SecretString`] (auto-registered with [`Redactor`]).
    StaticBearer(SecretString),
    /// Static custom header value wrapped in [`SecretString`] (auto-registered with [`Redactor`]).
    StaticHeader {
        /// Target HTTP header name.
        header_name: String,
        /// Zeroizing secret header value.
        value: SecretString,
    },
}

impl Clone for NdcAuthConfig {
    fn clone(&self) -> Self {
        match self {
            Self::None => Self::None,
            Self::BearerSecretRef { secret_ref } => Self::BearerSecretRef {
                secret_ref: secret_ref.clone(),
            },
            Self::HeaderSecretRef {
                header_name,
                secret_ref,
            } => Self::HeaderSecretRef {
                header_name: header_name.clone(),
                secret_ref: secret_ref.clone(),
            },
            Self::StaticBearer(secret) => Self::StaticBearer(secret.duplicate()),
            Self::StaticHeader { header_name, value } => Self::StaticHeader {
                header_name: header_name.clone(),
                value: value.duplicate(),
            },
        }
    }
}

impl fmt::Debug for NdcAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::BearerSecretRef { secret_ref } => f
                .debug_struct("BearerSecretRef")
                .field("secret_ref", secret_ref)
                .finish(),
            Self::HeaderSecretRef {
                header_name,
                secret_ref,
            } => f
                .debug_struct("HeaderSecretRef")
                .field("header_name", header_name)
                .field("secret_ref", secret_ref)
                .finish(),
            Self::StaticBearer(_) => f
                .debug_tuple("StaticBearer")
                .field(&REDACTED_TOKEN)
                .finish(),
            Self::StaticHeader { header_name, .. } => f
                .debug_struct("StaticHeader")
                .field("header_name", header_name)
                .field("value", &REDACTED_TOKEN)
                .finish(),
        }
    }
}

impl NdcAuthConfig {
    /// Converts a `gap.toml` [`BranchAuthSpec`] into an [`NdcAuthConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`NdcConfigError`] if `auth` is incomplete (missing secret or header name).
    pub fn from_branch_auth(auth: &BranchAuthSpec) -> Result<Self, NdcConfigError> {
        match auth.kind {
            BranchAuthKind::None => Ok(Self::None),
            BranchAuthKind::Bearer => {
                let secret_ref = auth
                    .secret
                    .as_ref()
                    .map(ToString::to_string)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| NdcConfigError::Invalid {
                        field: "auth",
                        reason: "bearer auth requires a SecretRef".to_owned(),
                    })?;
                Ok(Self::BearerSecretRef { secret_ref })
            }
            BranchAuthKind::ApiKey => {
                let header_name = auth
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| NdcConfigError::Invalid {
                        field: "auth",
                        reason: "api_key auth requires a non-empty header name".to_owned(),
                    })?
                    .to_owned();
                let secret_ref = auth
                    .secret
                    .as_ref()
                    .map(ToString::to_string)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| NdcConfigError::Invalid {
                        field: "auth",
                        reason: "api_key auth requires a SecretRef".to_owned(),
                    })?;
                Ok(Self::HeaderSecretRef {
                    header_name,
                    secret_ref,
                })
            }
        }
    }

    /// Resolves any credential into `(header_name, SecretString)` via `vault` and registers every
    /// raw secret value with `redactor` (`SEC-041`, `INV-15`).
    pub fn resolve_header(
        &self,
        vault: &dyn Vault,
        redactor: &Redactor,
    ) -> NgcResult<Option<(String, SecretString)>> {
        match self {
            Self::None => Ok(None),
            Self::BearerSecretRef { secret_ref } => {
                let secret = resolve_vault_secret(secret_ref, vault, redactor)?;
                if secret.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "resolved NDC bearer credential is empty",
                    ));
                }
                let bearer = SecretString::new(format!("Bearer {}", secret.expose_secret()));
                redactor.register_secret(&bearer);
                Ok(Some(("authorization".to_owned(), bearer)))
            }
            Self::HeaderSecretRef {
                header_name,
                secret_ref,
            } => {
                validate_auth_header_name(header_name)
                    .map_err(|e| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, e.to_string()))?;
                let secret = resolve_vault_secret(secret_ref, vault, redactor)?;
                if secret.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "resolved NDC header credential is empty",
                    ));
                }
                Ok(Some((header_name.clone(), secret)))
            }
            Self::StaticBearer(secret) => {
                if secret.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "static NDC bearer credential must not be empty",
                    ));
                }
                redactor.register_secret(secret);
                let bearer = SecretString::new(format!("Bearer {}", secret.expose_secret()));
                redactor.register_secret(&bearer);
                Ok(Some(("authorization".to_owned(), bearer)))
            }
            Self::StaticHeader { header_name, value } => {
                validate_auth_header_name(header_name)
                    .map_err(|e| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, e.to_string()))?;
                if value.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "static NDC header credential must not be empty",
                    ));
                }
                redactor.register_secret(value);
                Ok(Some((header_name.clone(), value.duplicate())))
            }
        }
    }
}

/// Resolves `secret_ref` from [`Vault`] and immediately registers it with [`Redactor`] (`SEC-041`, `INV-15`).
pub fn resolve_vault_secret(
    secret_ref: &str,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> NgcResult<SecretString> {
    let resolved = if secret_ref.contains("://") {
        let parsed = SecretRef::from_str(secret_ref).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "invalid secret reference for NDC connector",
            )
        })?;
        match parsed {
            SecretRef::Vault { provider, name } => {
                let composite = format!("{provider}/{name}");
                vault
                    .get_secret(&composite)
                    .or_else(|_| vault.get_secret(&name))
            }
            SecretRef::Env { var } => vault
                .get_secret(&format!("env://{var}"))
                .or_else(|_| vault.get_secret(&var)),
            SecretRef::File { path } => vault.get_secret(&path),
        }
    } else {
        vault.get_secret(secret_ref)
    };

    let secret = resolved.map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "NDC connector credential could not be resolved from Vault",
        )
    })?;
    redactor.register_secret(&secret);
    Ok(secret)
}

/// Validation failure returned when constructing or verifying [`NdcConfig`] (`NDC-008`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NdcConfigError {
    /// Configuration field failed validation.
    #[error("invalid NDC connector configuration `{field}`: {reason}")]
    Invalid {
        /// Offending configuration field name.
        field: &'static str,
        /// Redacted validation error reason.
        reason: String,
    },
}

/// Complete validated configuration for [`crate::connector::NdcConnector`] (`NDC-001`..`NDC-008`).
#[derive(Clone)]
pub struct NdcConfig {
    /// Logical branch identifier advertised as `connector_id`.
    pub branch_id: String,
    /// Connector semantic version advertised in `Describe`.
    pub connector_version: String,
    /// Base HTTP(S) URL of the upstream NDC v0.2 connector (without userinfo, query, or fragment).
    pub endpoint: String,
    /// Outbound authentication configuration (`Vault` ref or zeroizing `SecretString`).
    pub auth: NdcAuthConfig,
    /// Mandatory tenant isolation column name (`"tenant_id"` default, `NDC-002`, `INV-09`).
    pub tenant_column: String,
    /// Explicit allow-list of unisolated collections permitted for **read-only** queries (`NDC-002`).
    pub global_read_only_collections: BTreeSet<String>,
    /// Disables `POST /mutation` writes when `true` (default `true`, `NDC-004`).
    pub read_only: bool,
    /// Maximum rows requested per `POST /query` (`1..=1_000`, default `1_000`, `NDC-005`).
    pub max_rows: u32,
    /// Maximum distinct variable sets per batched `POST /query` (`>= 1`, default `64`, `NDC-003`).
    pub max_batch_size: u32,
    /// Maximum concurrent in-flight connector RPCs (`>= 1`, default `64`, `NGC-071`).
    pub max_in_flight: u32,
    /// Maximum serialized row bytes emitted in a `Query` stream (`4 MiB` default, `NGC-027`).
    pub max_response_bytes: u64,
    /// Hard cap on raw upstream HTTP response body bytes (`16 MiB` default, `ADR-033`).
    pub max_upstream_body_bytes: usize,
    /// Allow cleartext `http://` to loopback/explicitly allow-listed hosts (`SEC-075`).
    pub allow_insecure_http: bool,
    /// Explicit `EgressGuard` host/CIDR allow-list entries (`SEC-075`).
    pub egress_allow: Vec<String>,
    /// Optional pre-resolved socket address pinned directly without secondary DNS (`SEC-075`).
    /// Still validated against the active [`EgressPolicy`] before dialing.
    pub pinned_addr: Option<SocketAddr>,
    /// Optional explicit [`EgressPolicy`] overriding `EgressPolicy::for_branch`.
    pub egress_policy: Option<EgressPolicy>,
    /// Per-request wall-clock timeout (`30 s` default, `NDC-008`).
    pub timeout: Duration,
    /// Optional TLS client config required for `https://` endpoints (`ADR-033`).
    pub tls: Option<TlsClientConfig>,
    /// Gateway Ed25519 verifying public key used to authenticate `ApprovalProof` (`NDC-004`, `NGC-032`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Field-to-`@pii(kind: ...)` annotations keyed by `"<collection>.<field>"`, `"<Type>.<field>"`,
    /// or `"<field>"` (`NDC-001`).
    pub pii_fields: BTreeMap<String, String>,
    /// Explicit `@sideEffect` levels for NDC procedures (`NDC-004`).
    pub side_effect_overrides: BTreeMap<String, NdcSideEffectLevel>,
    /// Optional `@compensate(with: "...")` operation mappings for reversible procedures (`NGC-033`).
    pub compensations: BTreeMap<String, String>,
    /// Optional opt-in allowing procedures that do not accept `tenant_column` in arguments (default `false`).
    pub allow_unscoped_procedures: bool,
}

impl fmt::Debug for NdcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NdcConfig")
            .field("branch_id", &self.branch_id)
            .field("connector_version", &self.connector_version)
            .field("endpoint", &self.endpoint)
            .field("auth", &self.auth)
            .field("tenant_column", &self.tenant_column)
            .field(
                "global_read_only_collections",
                &self.global_read_only_collections,
            )
            .field("read_only", &self.read_only)
            .field("max_rows", &self.max_rows)
            .field("max_batch_size", &self.max_batch_size)
            .field("max_in_flight", &self.max_in_flight)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_upstream_body_bytes", &self.max_upstream_body_bytes)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("egress_allow", &self.egress_allow)
            .field("pinned_addr", &self.pinned_addr)
            .field("has_custom_egress_policy", &self.egress_policy.is_some())
            .field("timeout", &self.timeout)
            .field("has_tls", &self.tls.is_some())
            .field(
                "has_approval_verifying_key",
                &self.approval_verifying_key.is_some(),
            )
            .field("pii_fields_count", &self.pii_fields.len())
            .field("allow_unscoped_procedures", &self.allow_unscoped_procedures)
            .finish()
    }
}

impl NdcConfig {
    /// Creates an [`NdcConfig`] with conservative fail-closed defaults (`read_only = true`,
    /// `allow_insecure_http = false`, `tenant_column = "tenant_id"`, `max_rows = 1_000`).
    #[must_use]
    pub fn new(branch_id: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            branch_id: branch_id.into(),
            connector_version: env!("CARGO_PKG_VERSION").to_owned(),
            endpoint: endpoint.into(),
            auth: NdcAuthConfig::None,
            tenant_column: DEFAULT_TENANT_COLUMN.to_owned(),
            global_read_only_collections: BTreeSet::new(),
            read_only: true,
            max_rows: DEFAULT_MAX_ROWS,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_upstream_body_bytes: DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            allow_insecure_http: false,
            egress_allow: Vec::new(),
            pinned_addr: None,
            egress_policy: None,
            timeout: DEFAULT_TIMEOUT,
            tls: None,
            approval_verifying_key: None,
            pii_fields: BTreeMap::new(),
            side_effect_overrides: BTreeMap::new(),
            compensations: BTreeMap::new(),
            allow_unscoped_procedures: false,
        }
    }

    /// Sets upstream auth configuration.
    #[must_use]
    pub fn with_auth(mut self, auth: NdcAuthConfig) -> Self {
        self.auth = auth;
        self
    }

    /// Sets `tenant_column` (`NDC-002`).
    #[must_use]
    pub fn with_tenant_column(mut self, column: impl Into<String>) -> Self {
        self.tenant_column = column.into();
        self
    }

    /// Adds a collection to `global_read_only_collections` (`NDC-002`).
    #[must_use]
    pub fn with_global_read_only_collection(mut self, collection: impl Into<String>) -> Self {
        self.global_read_only_collections.insert(collection.into());
        self
    }

    /// Sets `global_read_only_collections` (`NDC-002`).
    #[must_use]
    pub fn with_global_read_only_collections(mut self, collections: BTreeSet<String>) -> Self {
        self.global_read_only_collections = collections;
        self
    }

    /// Sets `read_only` (`NDC-004`).
    #[must_use]
    pub const fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Sets `max_rows` (`1..=1_000`, `NDC-005`).
    #[must_use]
    pub const fn with_max_rows(mut self, max_rows: u32) -> Self {
        self.max_rows = max_rows;
        self
    }

    /// Sets `max_batch_size` (`NDC-003`).
    #[must_use]
    pub const fn with_max_batch_size(mut self, max_batch_size: u32) -> Self {
        self.max_batch_size = max_batch_size;
        self
    }

    /// Sets `max_in_flight`.
    #[must_use]
    pub const fn with_max_in_flight(mut self, max_in_flight: u32) -> Self {
        self.max_in_flight = max_in_flight;
        self
    }

    /// Sets `max_response_bytes`.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: u64) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Sets `max_upstream_body_bytes`.
    #[must_use]
    pub const fn with_max_upstream_body_bytes(mut self, max_upstream_body_bytes: usize) -> Self {
        self.max_upstream_body_bytes = max_upstream_body_bytes;
        self
    }

    /// Sets `allow_insecure_http` (`SEC-075`).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Sets `egress_allow` entries (`SEC-075`).
    #[must_use]
    pub fn with_egress_allow(mut self, allow: Vec<String>) -> Self {
        self.egress_allow = allow;
        self
    }

    /// Sets an explicit `pinned_addr` validated by `EgressGuard` (`SEC-075`).
    #[must_use]
    pub const fn with_pinned_addr(mut self, addr: SocketAddr) -> Self {
        self.pinned_addr = Some(addr);
        self
    }

    /// Sets an explicit [`EgressPolicy`] overriding `EgressPolicy::for_branch` (`SEC-075`).
    #[must_use]
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress_policy = Some(policy);
        self
    }

    /// Sets per-request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Attaches a [`TlsClientConfig`] for `https://` endpoints (`ADR-033`).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Sets the gateway Ed25519 verifying key for `ApprovalProof` (`NDC-004`, `NGC-032`).
    #[must_use]
    pub fn with_approval_verifying_key(mut self, key: Ed25519VerifyingKey) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Registers a `@pii(kind: ...)` field annotation (`"<collection>.<field>"`, `"<Type>.<field>"`, or `"<field>"`).
    #[must_use]
    pub fn with_pii_field(mut self, field_key: impl Into<String>, kind: impl Into<String>) -> Self {
        self.pii_fields.insert(field_key.into(), kind.into());
        self
    }

    /// Sets an explicit `@sideEffect` level for a mutation procedure (`NDC-004`).
    #[must_use]
    pub fn with_side_effect_override(
        mut self,
        procedure: impl Into<String>,
        level: NdcSideEffectLevel,
    ) -> Self {
        self.side_effect_overrides.insert(procedure.into(), level);
        self
    }

    /// Sets an explicit `@compensate(with: ...)` mapping for a procedure (`NGC-033`).
    #[must_use]
    pub fn with_compensation(
        mut self,
        procedure: impl Into<String>,
        compensation_op: impl Into<String>,
    ) -> Self {
        self.compensations
            .insert(procedure.into(), compensation_op.into());
        self
    }

    /// Sets whether procedures without a `tenant_column` argument are allowed (`false` by default).
    #[must_use]
    pub const fn with_allow_unscoped_procedures(mut self, allow: bool) -> Self {
        self.allow_unscoped_procedures = allow;
        self
    }

    /// Resolves the effective [`EgressPolicy`] for this branch (`ADR-033`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`NdcConfigError`] if `egress_allow` entries fail policy parsing.
    pub fn effective_egress_policy(&self) -> Result<EgressPolicy, NdcConfigError> {
        if let Some(ref policy) = self.egress_policy {
            return Ok(policy.clone());
        }
        EgressPolicy::for_branch(&self.endpoint, self.allow_insecure_http, &self.egress_allow)
            .map_err(|e| NdcConfigError::Invalid {
                field: "egress_allow",
                reason: e.to_string(),
            })
    }

    /// Validates all structural and security invariants on [`NdcConfig`] (`NDC-002`, `NDC-005`, `NDC-008`).
    ///
    /// # Errors
    ///
    /// Returns [`NdcConfigError`] on invalid endpoint URL, embedded credentials, out-of-range
    /// bounds (`max_rows == 0` or `> 1_000`), invalid identifiers, or malformed auth/egress settings.
    pub fn validate(&self) -> Result<(), NdcConfigError> {
        if self.branch_id.trim().is_empty()
            || self.branch_id.len() > 128
            || self
                .branch_id
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'.')
        {
            return Err(NdcConfigError::Invalid {
                field: "branch_id",
                reason: "must be a non-empty identifier (1..=128 bytes) without whitespace, control chars, or `.`".to_owned(),
            });
        }

        validate_ndc_endpoint(&self.endpoint)?;

        if !is_safe_column_identifier(&self.tenant_column) {
            return Err(NdcConfigError::Invalid {
                field: "tenant_column",
                reason: "must be a valid [A-Za-z_][A-Za-z0-9_]* identifier".to_owned(),
            });
        }

        for col in &self.global_read_only_collections {
            if col.trim().is_empty() || col.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(NdcConfigError::Invalid {
                    field: "global_read_only_collections",
                    reason: "collection names must be non-empty without whitespace or control characters".to_owned(),
                });
            }
        }

        if self.max_rows == 0 || self.max_rows > MAX_NDC_ROWS {
            return Err(NdcConfigError::Invalid {
                field: "max_rows",
                reason: format!("must be within 1..={MAX_NDC_ROWS} (NDC-005, GQL-040)"),
            });
        }
        if self.max_batch_size == 0 {
            return Err(NdcConfigError::Invalid {
                field: "max_batch_size",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.max_in_flight == 0 {
            return Err(NdcConfigError::Invalid {
                field: "max_in_flight",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.max_response_bytes < 1024 {
            return Err(NdcConfigError::Invalid {
                field: "max_response_bytes",
                reason: "must be at least 1024 bytes".to_owned(),
            });
        }
        if self.max_upstream_body_bytes < 1024 {
            return Err(NdcConfigError::Invalid {
                field: "max_upstream_body_bytes",
                reason: "must be at least 1024 bytes".to_owned(),
            });
        }
        if self.timeout.is_zero() {
            return Err(NdcConfigError::Invalid {
                field: "timeout",
                reason: "must be greater than zero".to_owned(),
            });
        }

        for entry in &self.egress_allow {
            AllowRule::parse(entry).map_err(|e| NdcConfigError::Invalid {
                field: "egress_allow",
                reason: e.to_string(),
            })?;
        }
        let _ = self.effective_egress_policy()?;

        if let Some(addr) = self.pinned_addr
            && addr.port() == 0
        {
            return Err(NdcConfigError::Invalid {
                field: "pinned_addr",
                reason: "pinned socket port must be non-zero".to_owned(),
            });
        }

        validate_auth_config(&self.auth)?;

        for (k, v) in &self.pii_fields {
            if k.trim().is_empty()
                || v.trim().is_empty()
                || v.contains('"')
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(NdcConfigError::Invalid {
                    field: "pii_fields",
                    reason: "PII field keys and kinds must be non-empty and free of quotes or control characters".to_owned(),
                });
            }
        }

        for (proc_name, comp_name) in &self.compensations {
            if proc_name.trim().is_empty()
                || !is_allowed_graphql_identifier(comp_name)
                || comp_name.starts_with("__")
            {
                return Err(NdcConfigError::Invalid {
                    field: "compensations",
                    reason: "procedure name must be non-empty and compensation name must be a valid non-dunder GraphQL identifier".to_owned(),
                });
            }
        }

        Ok(())
    }
}

fn validate_ndc_endpoint(endpoint: &str) -> Result<(), NdcConfigError> {
    if endpoint.trim().is_empty() || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(NdcConfigError::Invalid {
            field: "endpoint",
            reason: "must be a non-empty HTTP(S) URL without whitespace or control characters"
                .to_owned(),
        });
    }
    let parsed = Url::parse(endpoint).map_err(|err| NdcConfigError::Invalid {
        field: "endpoint",
        reason: format!("malformed NDC endpoint URL: {err}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(NdcConfigError::Invalid {
            field: "endpoint",
            reason: "scheme must be `http` or `https`".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NdcConfigError::Invalid {
            field: "endpoint",
            reason: "embedded credentials (`user:pass@`) are forbidden (INV-15)".to_owned(),
        });
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(NdcConfigError::Invalid {
            field: "endpoint",
            reason: "endpoint URL must include a host".to_owned(),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(NdcConfigError::Invalid {
            field: "endpoint",
            reason: "endpoint base URL must not include a query string or fragment".to_owned(),
        });
    }
    Ok(())
}

fn validate_auth_header_name(name: &str) -> Result<(), NdcConfigError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(NdcConfigError::Invalid {
            field: "auth",
            reason: "custom auth header name must not be empty".to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_AUTH_HEADERS.contains(&lower.as_str()) {
        return Err(NdcConfigError::Invalid {
            field: "auth",
            reason: format!("header `{trimmed}` is reserved and cannot be overridden"),
        });
    }
    HeaderName::from_bytes(trimmed.as_bytes()).map_err(|_| NdcConfigError::Invalid {
        field: "auth",
        reason: format!("invalid HTTP header name `{trimmed}`"),
    })?;
    Ok(())
}

fn validate_auth_config(auth: &NdcAuthConfig) -> Result<(), NdcConfigError> {
    match auth {
        NdcAuthConfig::None => Ok(()),
        NdcAuthConfig::BearerSecretRef { secret_ref } => validate_secret_ref_string(secret_ref),
        NdcAuthConfig::HeaderSecretRef {
            header_name,
            secret_ref,
        } => {
            validate_auth_header_name(header_name)?;
            validate_secret_ref_string(secret_ref)
        }
        NdcAuthConfig::StaticBearer(secret) => {
            if secret.is_empty() {
                return Err(NdcConfigError::Invalid {
                    field: "auth",
                    reason: "static bearer token must not be empty".to_owned(),
                });
            }
            Ok(())
        }
        NdcAuthConfig::StaticHeader { header_name, value } => {
            validate_auth_header_name(header_name)?;
            if value.is_empty() {
                return Err(NdcConfigError::Invalid {
                    field: "auth",
                    reason: "static auth header value must not be empty".to_owned(),
                });
            }
            Ok(())
        }
    }
}

fn validate_secret_ref_string(secret_ref: &str) -> Result<(), NdcConfigError> {
    if secret_ref.trim().is_empty() || secret_ref.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(NdcConfigError::Invalid {
            field: "auth",
            reason: "secret reference must be non-empty without whitespace".to_owned(),
        });
    }
    if secret_ref.contains("://") {
        SecretRef::from_str(secret_ref).map_err(|e| NdcConfigError::Invalid {
            field: "auth",
            reason: e.to_string(),
        })?;
    }
    Ok(())
}

/// Checks whether `ident` is a valid ASCII `[A-Za-z_][A-Za-z0-9_]*` column identifier.
#[must_use]
pub fn is_safe_column_identifier(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if bytes.len() > 128 {
        return false;
    }
    (first.is_ascii_alphabetic() || first == b'_')
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}
