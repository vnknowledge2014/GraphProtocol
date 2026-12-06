//! Configuration, identifier validation, and `Vault`-backed credential resolution for
//! `gap-ngc-surreal` (`DATA-007`..`DATA-011`, `DATA-015`, `INV-09`, `INV-15`, `SEC-041`, `GQL-040`).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use gap_core::config::{BranchAuthKind, BranchAuthSpec, SecretRef};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_net::TlsClientConfig;
use gap_sec::crypto::{Ed25519VerifyingKey, base64_encode};
use gap_sec::vault::{Redactor, SecretString, Vault};
use thiserror::Error;
use url::Url;

/// Default tenant isolation field name (`DATA-009`, `INV-09`).
pub const DEFAULT_TENANT_FIELD: &str = "tenant_id";

/// Hard upper bound on rows returned per SurrealDB query (`DATA-011`, `GQL-040`).
pub const MAX_ROWS_CAP: u32 = 1_000;

/// Default maximum rows per query (`<= MAX_ROWS_CAP`).
pub const DEFAULT_MAX_ROWS: u32 = 100;

/// Hard upper bound on multi-hop `RELATE` traversal depth (`DATA-011`, `GQL-040`).
pub const HARD_MAX_DEPTH: u8 = 16;

/// Default maximum multi-hop `RELATE` traversal depth (`<= HARD_MAX_DEPTH`).
pub const DEFAULT_MAX_DEPTH: u8 = 4;

/// Default concurrent in-flight RPC cap.
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 64;

/// Default `foreach` batch size cap.
pub const DEFAULT_MAX_BATCH_SIZE: u32 = 64;

/// Default maximum serialized protobuf row bytes returned by a `Query` stream (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Default maximum HTTP response body size accepted from SurrealDB `/sql` (`16 MiB`).
pub const DEFAULT_MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default per-attempt HTTP timeout (`30 s`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum allowed length of a SurrealQL identifier segment.
pub const MAX_SURREAL_IDENT_LEN: usize = 128;

/// Maximum bounded read-only freshness window (in ms) for SurrealDB v4+ replicas (`DATA-015`).
pub const MAX_READ_ONLY_STALENESS_MS: u64 = 60_000;

/// HTTP SQL endpoint layout mode for SurrealDB 3.x vs 4.x (`DATA-015`, `ADR-040`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurrealSqlEndpointMode {
    /// Legacy/v3 & v4 header-scoped `POST /sql` with `surreal-ns` / `surreal-db` headers.
    #[default]
    HeaderScoped,
    /// SurrealDB v4.x path-scoped `POST /ns/{ns}/db/{db}/sql` with validated ASCII identifiers.
    PathScopedV4,
}

/// Validates that `ident` matches `[A-Za-z_][A-Za-z0-9_]*` and `1..=128` bytes (`DATA-009`, `TM-02`).
#[must_use]
pub fn is_valid_surreal_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SURREAL_IDENT_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validates a SurrealQL identifier (`[A-Za-z_][A-Za-z0-9_]*`), returning `INVALID_ARGUMENT` otherwise.
pub fn validate_surreal_ident<'a>(ident: &'a str, kind: &str) -> Result<&'a str, NgcErrorInfo> {
    if !is_valid_surreal_ident(ident) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "invalid SurrealQL {kind} identifier: must match [A-Za-z_][A-Za-z0-9_]* (1..=128 chars)"
            ),
        ));
    }
    Ok(ident)
}

/// Validates a Surreal header token (`surreal-ns`, `surreal-db`), forbidding whitespace/control chars/CR/LF.
pub fn validate_surreal_header_value(
    value: &str,
    field: &'static str,
) -> Result<(), SurrealConfigError> {
    if value.is_empty()
        || value.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SurrealConfigError::Invalid {
            field,
            reason: "must be non-empty and contain no whitespace, CR/LF, or control characters"
                .to_owned(),
        });
    }
    Ok(())
}

/// Validates a path-safe SurrealDB v4 namespace or database identifier (`1..=128` ASCII
/// `[A-Za-z0-9_-]`) for `/ns/{ns}/db/{db}/sql` endpoints (`DATA-015`).
///
/// # Errors
///
/// Returns [`SurrealConfigError::Invalid`] if the value is empty, exceeds 128 bytes,
/// contains traversal/URI delimiters (`/`, `?`, `#`, `%`, `.`), whitespace, or non-ASCII bytes.
pub fn validate_surreal_path_ident(
    value: &str,
    field: &'static str,
) -> Result<(), SurrealConfigError> {
    if value.is_empty()
        || value.len() > MAX_SURREAL_IDENT_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(SurrealConfigError::Invalid {
            field,
            reason: "must contain 1..=128 ASCII [A-Za-z0-9_-] characters when path_scoped_v4 is enabled (DATA-015)".to_owned(),
        });
    }
    Ok(())
}

/// Parses and validates a SurrealDB HTTP(S) endpoint URL, forbidding embedded credentials,
/// query/fragment components, and whitespace/control characters, and resolves the canonical
/// `/sql` target URL (`DATA-007`, `INV-15`).
///
/// # Errors
///
/// Returns [`SurrealConfigError::Invalid`] if the endpoint URL is malformed or unsafe.
pub fn parse_endpoint_sql_url(endpoint: &str) -> Result<(Url, String), SurrealConfigError> {
    if endpoint.is_empty()
        || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SurrealConfigError::Invalid {
            field: "endpoint",
            reason: "must be a non-empty URL without whitespace or control characters".to_owned(),
        });
    }
    let parsed = Url::parse(endpoint).map_err(|err| SurrealConfigError::Invalid {
        field: "endpoint",
        reason: format!("invalid URL: {err}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SurrealConfigError::Invalid {
            field: "endpoint",
            reason: "scheme must be http:// or https://".to_owned(),
        });
    }
    if parsed.host_str().is_none() || !parsed.has_authority() {
        return Err(SurrealConfigError::Invalid {
            field: "endpoint",
            reason: "endpoint must specify a host".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SurrealConfigError::Invalid {
            field: "endpoint",
            reason: "embedded userinfo (`user:pass@`) is forbidden (INV-15)".to_owned(),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SurrealConfigError::Invalid {
            field: "endpoint",
            reason: "endpoint must not contain query or fragment components".to_owned(),
        });
    }

    let mut sql_url = parsed.clone();
    let trimmed_path = parsed.path().trim_end_matches('/');
    let next_path = if trimmed_path.is_empty() {
        "/sql".to_owned()
    } else if trimmed_path.ends_with("/sql") {
        trimmed_path.to_owned()
    } else {
        format!("{trimmed_path}/sql")
    };
    sql_url.set_path(&next_path);
    let sql_str = sql_url.to_string();
    Ok((parsed, sql_str))
}

/// Resolves the target SurrealDB HTTP `/sql` URL according to `mode` (`DATA-015`, `ADR-040`).
///
/// - [`SurrealSqlEndpointMode::HeaderScoped`] preserves `POST /sql`.
/// - [`SurrealSqlEndpointMode::PathScopedV4`] validates `namespace` and `database` as path-safe
///   `[A-Za-z0-9_-]{1,128}` segments and formats `<base>/ns/<namespace>/db/<database>/sql`.
///
/// # Errors
///
/// Returns [`SurrealConfigError::Invalid`] when `endpoint`, `namespace`, or `database` is invalid.
pub fn resolve_endpoint_sql_url(
    endpoint: &str,
    mode: SurrealSqlEndpointMode,
    namespace: &str,
    database: &str,
) -> Result<(Url, String), SurrealConfigError> {
    let (parsed, header_sql) = parse_endpoint_sql_url(endpoint)?;
    match mode {
        SurrealSqlEndpointMode::HeaderScoped => Ok((parsed, header_sql)),
        SurrealSqlEndpointMode::PathScopedV4 => {
            validate_surreal_path_ident(namespace, "namespace")?;
            validate_surreal_path_ident(database, "database")?;
            let mut scoped = parsed.clone();
            let trimmed = parsed.path().trim_end_matches('/');
            let base_path = trimmed
                .strip_suffix("/sql")
                .unwrap_or(trimmed)
                .trim_end_matches('/');
            scoped.set_path(&format!("{base_path}/ns/{namespace}/db/{database}/sql"));
            Ok((parsed, scoped.to_string()))
        }
    }
}

/// Validation failure returned when building [`SurrealConfig`] or resolving transport settings.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SurrealConfigError {
    /// A configuration field failed structural or safety validation.
    #[error("invalid surreal connector configuration `{field}`: {reason}")]
    Invalid {
        /// Offending field name.
        field: &'static str,
        /// Redacted reason.
        reason: String,
    },
}

/// Upstream SurrealDB authentication configuration referencing `Vault` keys / [`SecretRef`]s (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SurrealAuthConfig {
    /// No `Authorization` header sent.
    #[default]
    None,
    /// HTTP Basic authentication (`Authorization: Basic <base64(user:pass)>`).
    Basic {
        /// Non-secret username when `username_secret` is `None`.
        username: Option<String>,
        /// Optional `Vault` key or `SecretRef` for the username.
        username_secret: Option<String>,
        /// `Vault` key or `SecretRef` for the password (`INV-15`).
        password_secret: String,
    },
    /// Bearer token (`Authorization: Bearer <token>`), resolved from `Vault`.
    Bearer {
        /// `Vault` key or `SecretRef` for the bearer token.
        token_secret: String,
    },
    /// SurrealDB JWT token (`Authorization: Bearer <jwt>`), resolved from `Vault`.
    Jwt {
        /// `Vault` key or `SecretRef` for the JWT token.
        token_secret: String,
    },
}

impl SurrealAuthConfig {
    /// Creates HTTP Basic auth configuration using a static username and a `Vault` secret reference
    /// for the password (`INV-15`).
    #[must_use]
    pub fn basic(username: impl Into<String>, password_secret: impl Into<String>) -> Self {
        Self::Basic {
            username: Some(username.into()),
            username_secret: None,
            password_secret: password_secret.into(),
        }
    }

    /// Creates HTTP Basic auth configuration resolving both username and password from `Vault`.
    #[must_use]
    pub fn basic_from_vault(
        username_secret: impl Into<String>,
        password_secret: impl Into<String>,
    ) -> Self {
        Self::Basic {
            username: None,
            username_secret: Some(username_secret.into()),
            password_secret: password_secret.into(),
        }
    }

    /// Creates Bearer token auth resolved from `Vault`.
    #[must_use]
    pub fn bearer(token_secret: impl Into<String>) -> Self {
        Self::Bearer {
            token_secret: token_secret.into(),
        }
    }

    /// Creates SurrealDB JWT auth resolved from `Vault`.
    #[must_use]
    pub fn jwt(token_secret: impl Into<String>) -> Self {
        Self::Jwt {
            token_secret: token_secret.into(),
        }
    }

    /// Converts a [`BranchAuthSpec`] from `gap.toml` into [`SurrealAuthConfig`].
    pub fn from_branch_auth(auth: &BranchAuthSpec) -> Result<Self, SurrealConfigError> {
        match auth.kind {
            BranchAuthKind::None => Ok(Self::None),
            BranchAuthKind::Bearer => {
                let secret = auth
                    .secret
                    .as_ref()
                    .ok_or_else(|| SurrealConfigError::Invalid {
                        field: "auth",
                        reason: "bearer auth requires a SecretRef".to_owned(),
                    })?;
                Ok(Self::Bearer {
                    token_secret: secret.to_string(),
                })
            }
            BranchAuthKind::ApiKey => {
                let secret = auth
                    .secret
                    .as_ref()
                    .ok_or_else(|| SurrealConfigError::Invalid {
                        field: "auth",
                        reason: "api_key/jwt auth requires a SecretRef".to_owned(),
                    })?;
                Ok(Self::Jwt {
                    token_secret: secret.to_string(),
                })
            }
        }
    }

    /// Returns `true` when authentication sends credentials.
    #[must_use]
    pub const fn requires_credentials(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Validates structural fields on [`SurrealAuthConfig`].
    pub fn validate(&self) -> Result<(), SurrealConfigError> {
        match self {
            Self::None => Ok(()),
            Self::Basic {
                username,
                username_secret,
                password_secret,
            } => {
                let has_user = username.as_deref().is_some_and(|u| !u.trim().is_empty())
                    || username_secret
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if !has_user {
                    return Err(SurrealConfigError::Invalid {
                        field: "auth",
                        reason: "basic auth requires username or username_secret".to_owned(),
                    });
                }
                if password_secret.trim().is_empty() {
                    return Err(SurrealConfigError::Invalid {
                        field: "auth",
                        reason: "basic auth requires non-empty password_secret".to_owned(),
                    });
                }
                Ok(())
            }
            Self::Bearer { token_secret } | Self::Jwt { token_secret } => {
                if token_secret.trim().is_empty() {
                    return Err(SurrealConfigError::Invalid {
                        field: "auth",
                        reason: "token auth requires non-empty token_secret".to_owned(),
                    });
                }
                Ok(())
            }
        }
    }
}

/// Resolves a credential reference from [`Vault`] and immediately registers it with [`Redactor`]
/// (`SEC-041`, `INV-15`).
pub fn resolve_vault_secret(
    secret_ref: &str,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> Result<SecretString, NgcErrorInfo> {
    let resolved = if secret_ref.contains("://") {
        let parsed = SecretRef::from_str(secret_ref).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "invalid secret reference for SurrealDB connector",
            )
        })?;
        match parsed {
            SecretRef::Vault { provider, name } => {
                let composite = format!("{provider}/{name}");
                vault
                    .get_secret(&composite)
                    .or_else(|_| vault.get_secret(&name))
                    .or_else(|_| vault.get_secret(secret_ref))
            }
            SecretRef::Env { var } => vault
                .get_secret(&format!("env://{var}"))
                .or_else(|_| vault.get_secret(&var)),
            SecretRef::File { path } => vault
                .get_secret(&format!("file://{path}"))
                .or_else(|_| vault.get_secret(&path)),
        }
    } else {
        vault.get_secret(secret_ref)
    };

    let secret = resolved.map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "SurrealDB credential could not be resolved from Vault",
        )
    })?;
    redactor.register_secret(&secret);
    Ok(secret)
}

/// Resolved, zeroize-on-drop HTTP `Authorization` credential registered with `Arc<Redactor>` (`INV-15`).
pub struct ResolvedSurrealAuth {
    header_value: Option<SecretString>,
}

impl fmt::Debug for ResolvedSurrealAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSurrealAuth")
            .field("configured", &self.header_value.is_some())
            .finish()
    }
}

impl ResolvedSurrealAuth {
    /// Empty unauthenticated state.
    #[must_use]
    pub const fn none() -> Self {
        Self { header_value: None }
    }

    /// Resolves `auth` via `vault` and registers raw and derived credential values in `redactor` (`SEC-041`, `INV-15`).
    pub fn resolve(
        auth: &SurrealAuthConfig,
        vault: &dyn Vault,
        redactor: &Redactor,
    ) -> Result<Self, NgcErrorInfo> {
        auth.validate()
            .map_err(|e| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, e.to_string()))?;
        match auth {
            SurrealAuthConfig::None => Ok(Self::none()),
            SurrealAuthConfig::Basic {
                username,
                username_secret,
                password_secret,
            } => {
                let resolved_user = if let Some(u_ref) = username_secret {
                    resolve_vault_secret(u_ref, vault, redactor)?
                } else if let Some(u) = username {
                    SecretString::from_slice(u)
                } else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "missing Basic auth username",
                    ));
                };
                let resolved_pass = resolve_vault_secret(password_secret, vault, redactor)?;
                let raw_pair = format!(
                    "{}:{}",
                    resolved_user.expose_secret(),
                    resolved_pass.expose_secret()
                );
                let encoded = SecretString::new(base64_encode(raw_pair.as_bytes()));
                redactor.register_secret(&encoded);
                let header = SecretString::new(format!("Basic {}", encoded.expose_secret()));
                redactor.register_secret(&header);
                Ok(Self {
                    header_value: Some(header),
                })
            }
            SurrealAuthConfig::Bearer { token_secret }
            | SurrealAuthConfig::Jwt { token_secret } => {
                let token = resolve_vault_secret(token_secret, vault, redactor)?;
                let header = SecretString::new(format!("Bearer {}", token.expose_secret()));
                redactor.register_secret(&header);
                Ok(Self {
                    header_value: Some(header),
                })
            }
        }
    }

    /// Borrows the resolved `Authorization` header value, if configured.
    #[must_use]
    pub fn authorization_header(&self) -> Option<&SecretString> {
        self.header_value.as_ref()
    }

    /// Explicit secret duplication for cloned transport instances.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            header_value: self.header_value.as_ref().map(SecretString::duplicate),
        }
    }
}

/// Complete configuration for the BSL-free SurrealDB 3.x HTTP `/sql` L4 adapter (`DATA-007`..`DATA-011`).
#[derive(Debug, Clone)]
pub struct SurrealConfig {
    /// Branch/connector identifier advertised in `Describe` (`connector_id`).
    pub branch_id: String,
    /// Connector semantic version advertised in `Describe`.
    pub connector_version: String,
    /// SurrealDB 3.x HTTP(S) base URL (without embedded `user:pass@` credentials, `INV-15`).
    pub endpoint: String,
    /// Target SurrealDB namespace sent in `surreal-ns` header (`DATA-008`).
    pub namespace: String,
    /// Target SurrealDB database sent in `surreal-db` header (`DATA-008`).
    pub database: String,
    /// Vault-backed upstream authentication settings (`Basic`, `Bearer`, `Jwt`, or `None`).
    pub auth: SurrealAuthConfig,
    /// Field name used for mandatory tenant isolation (`tenant_id` by default, `DATA-009`, `INV-09`).
    pub tenant_field: String,
    /// Maximum rows returned per query / traversal (`<= 1_000`, `DATA-011`).
    pub max_rows: u32,
    /// Maximum multi-hop `RELATE` traversal depth (`1..=16`, hard-capped `<= 16`, `DATA-011`, `GQL-040`).
    pub max_depth: u8,
    /// Read-only guard; defaults to `true` (rejects `Mutate` unless explicitly set `false`).
    pub read_only: bool,
    /// Allow cleartext `http://` to loopback / explicitly allow-listed hosts (`SEC-075`). Defaults `false`.
    pub allow_insecure_http: bool,
    /// Explicit `EgressGuard` host/CIDR allow-list (`SEC-075`, `ADR-033`).
    pub egress_allow: Vec<String>,
    /// Optional explicit allow-list of document tables. When non-empty (or when `allowed_relations`
    /// is non-empty), only listed document tables are exposed and queryable.
    pub allowed_tables: BTreeSet<String>,
    /// Optional explicit allow-list of `TYPE RELATION` edge tables.
    pub allowed_relations: BTreeSet<String>,
    /// Maximum concurrent in-flight RPCs (`>= 1`).
    pub max_in_flight: u32,
    /// Maximum `foreach` distinct variable sets per upstream batch (`>= 1`).
    pub max_batch_size: u32,
    /// Maximum serialized protobuf row bytes emitted in a `Query` stream (`NGC-027`).
    pub max_response_bytes: u64,
    /// Maximum HTTP response payload bytes accepted from `/sql` (`ADR-033`).
    pub max_upstream_body_bytes: usize,
    /// Per-attempt HTTP wall-clock timeout.
    pub request_timeout: Duration,
    /// Branch trust tier (`T1` default).
    pub trust_tier: TrustTier,
    /// Whether `Explain` is enabled (`NGC-001`).
    pub supports_explain: bool,
    /// Optional TLS CA certificate secret reference (`INV-15`).
    pub tls_ca_secret: Option<String>,
    /// Optional mTLS client certificate secret reference (`INV-15`).
    pub tls_cert_secret: Option<String>,
    /// Optional mTLS client private key secret reference (`INV-15`).
    pub tls_key_secret: Option<String>,
    /// Optional Ed25519 gateway verifying key for verifying `ApprovalProof` signatures (`NGC-032`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Optional 32-byte keyed-BLAKE3 key used to authenticate pagination cursors (`NGC-022`).
    /// When `None`, `SurrealConnector` generates a fresh random 32-byte per-instance key.
    pub cursor_key: Option<[u8; 32]>,
    /// Optional pre-resolved rustls client TLS/mTLS configuration (`ADR-033`, `SEC-075`).
    pub tls: Option<TlsClientConfig>,
    /// HTTP SQL endpoint routing mode (`HeaderScoped` `/sql` or `PathScopedV4` `/ns/{ns}/db/{db}/sql`, `DATA-015`).
    pub sql_endpoint_mode: SurrealSqlEndpointMode,
    /// Optional explicit SurrealDB compatibility target (`"v2"`, `"v3"`, or `"v4"`, `DATA-015`).
    pub compatibility_version: Option<String>,
    /// Enforce strict SurrealDB v4+ read-only session semantics (`x-surreal-read-only: true`, `DATA-015`).
    pub read_only_strict: bool,
    /// Optional bounded stale-read tolerance in milliseconds (`1..=60_000`, `DATA-015`).
    pub read_only_max_staleness_ms: Option<u64>,
}

impl PartialEq for SurrealConfig {
    fn eq(&self, other: &Self) -> bool {
        self.branch_id == other.branch_id
            && self.connector_version == other.connector_version
            && self.endpoint == other.endpoint
            && self.namespace == other.namespace
            && self.database == other.database
            && self.auth == other.auth
            && self.tenant_field == other.tenant_field
            && self.max_rows == other.max_rows
            && self.max_depth == other.max_depth
            && self.read_only == other.read_only
            && self.allow_insecure_http == other.allow_insecure_http
            && self.egress_allow == other.egress_allow
            && self.allowed_tables == other.allowed_tables
            && self.allowed_relations == other.allowed_relations
            && self.max_in_flight == other.max_in_flight
            && self.max_batch_size == other.max_batch_size
            && self.max_response_bytes == other.max_response_bytes
            && self.max_upstream_body_bytes == other.max_upstream_body_bytes
            && self.request_timeout == other.request_timeout
            && self.trust_tier == other.trust_tier
            && self.supports_explain == other.supports_explain
            && self.tls_ca_secret == other.tls_ca_secret
            && self.tls_cert_secret == other.tls_cert_secret
            && self.tls_key_secret == other.tls_key_secret
            && self.approval_verifying_key == other.approval_verifying_key
            && self.cursor_key == other.cursor_key
            && self.tls.is_some() == other.tls.is_some()
            && self.sql_endpoint_mode == other.sql_endpoint_mode
            && self.compatibility_version == other.compatibility_version
            && self.read_only_strict == other.read_only_strict
            && self.read_only_max_staleness_ms == other.read_only_max_staleness_ms
    }
}

impl Eq for SurrealConfig {}

impl SurrealConfig {
    /// Creates a [`SurrealConfig`] with safe defaults (`read_only = true`, `allow_insecure_http = false`,
    /// `tenant_field = "tenant_id"`, `max_rows = 100`, `max_depth = 4`).
    #[must_use]
    pub fn new(
        branch_id: impl Into<String>,
        endpoint: impl Into<String>,
        namespace: impl Into<String>,
        database: impl Into<String>,
    ) -> Self {
        Self {
            branch_id: branch_id.into(),
            connector_version: env!("CARGO_PKG_VERSION").to_owned(),
            endpoint: endpoint.into(),
            namespace: namespace.into(),
            database: database.into(),
            auth: SurrealAuthConfig::None,
            tenant_field: DEFAULT_TENANT_FIELD.to_owned(),
            max_rows: DEFAULT_MAX_ROWS,
            max_depth: DEFAULT_MAX_DEPTH,
            read_only: true,
            allow_insecure_http: false,
            egress_allow: Vec::new(),
            allowed_tables: BTreeSet::new(),
            allowed_relations: BTreeSet::new(),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_upstream_body_bytes: DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            trust_tier: TrustTier::T1,
            supports_explain: true,
            tls_ca_secret: None,
            tls_cert_secret: None,
            tls_key_secret: None,
            approval_verifying_key: None,
            cursor_key: None,
            tls: None,
            sql_endpoint_mode: SurrealSqlEndpointMode::HeaderScoped,
            compatibility_version: None,
            read_only_strict: false,
            read_only_max_staleness_ms: None,
        }
    }

    /// Sets `auth` configuration.
    #[must_use]
    pub fn with_auth(mut self, auth: SurrealAuthConfig) -> Self {
        self.auth = auth;
        self
    }

    /// Overrides `tenant_field` (default `"tenant_id"`).
    #[must_use]
    pub fn with_tenant_field(mut self, tenant_field: impl Into<String>) -> Self {
        self.tenant_field = tenant_field.into();
        self
    }

    /// Sets `max_rows` (validated `1..=1_000`).
    #[must_use]
    pub const fn with_max_rows(mut self, max_rows: u32) -> Self {
        self.max_rows = max_rows;
        self
    }

    /// Sets `max_depth` (validated `1..=16`).
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: u8) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Sets `read_only` (default `true`).
    #[must_use]
    pub const fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Sets `allow_insecure_http` (default `false`).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Sets explicit `EgressGuard` host/CIDR allow rules.
    #[must_use]
    pub fn with_egress_allow(mut self, allow: Vec<String>) -> Self {
        self.egress_allow = allow;
        self
    }

    /// Sets the explicit document table allowlist.
    #[must_use]
    pub fn with_allowed_tables<I, S>(mut self, tables: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the explicit `TYPE RELATION` edge table allowlist.
    #[must_use]
    pub fn with_allowed_relations<I, S>(mut self, relations: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_relations = relations.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `max_in_flight` (`>= 1`).
    #[must_use]
    pub const fn with_max_in_flight(mut self, max: u32) -> Self {
        self.max_in_flight = max;
        self
    }

    /// Sets `max_batch_size` (`>= 1`).
    #[must_use]
    pub const fn with_max_batch_size(mut self, max: u32) -> Self {
        self.max_batch_size = max;
        self
    }

    /// Sets `max_response_bytes`.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max: u64) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Sets `max_upstream_body_bytes`.
    #[must_use]
    pub const fn with_max_upstream_body_bytes(mut self, max: usize) -> Self {
        self.max_upstream_body_bytes = max;
        self
    }

    /// Sets `request_timeout`.
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Sets whether `Explain` is enabled.
    #[must_use]
    pub const fn with_supports_explain(mut self, supports: bool) -> Self {
        self.supports_explain = supports;
        self
    }

    /// Attaches an [`Ed25519VerifyingKey`] for `ApprovalProof` signature verification (`NGC-032`).
    #[must_use]
    pub fn with_approval_verifying_key(mut self, key: Ed25519VerifyingKey) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Sets an explicit 32-byte key for authenticating pagination cursors (`NGC-022`).
    #[must_use]
    pub const fn with_cursor_key(mut self, key: [u8; 32]) -> Self {
        self.cursor_key = Some(key);
        self
    }

    /// Attaches a pre-built [`TlsClientConfig`] for `https://` SurrealDB `/sql` endpoints (`ADR-033`).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Sets the HTTP SQL endpoint routing mode (`HeaderScoped` vs `PathScopedV4`, `DATA-015`).
    #[must_use]
    pub const fn with_sql_endpoint_mode(mut self, mode: SurrealSqlEndpointMode) -> Self {
        self.sql_endpoint_mode = mode;
        self
    }

    /// Sets the explicit SurrealDB compatibility version (`"v2"`, `"v3"`, or `"v4"`, `DATA-015`).
    #[must_use]
    pub fn with_compatibility_version(mut self, version: impl Into<String>) -> Self {
        self.compatibility_version = Some(version.into());
        self
    }

    /// Enables strict SurrealDB v4+ read-only session enforcement (`DATA-015`).
    #[must_use]
    pub const fn with_read_only_strict(mut self, strict: bool) -> Self {
        self.read_only_strict = strict;
        self
    }

    /// Sets the optional v4+ read-only freshness bound in milliseconds (`1..=60_000`, `DATA-015`).
    #[must_use]
    pub const fn with_read_only_max_staleness_ms(mut self, ms: u64) -> Self {
        self.read_only_max_staleness_ms = Some(ms);
        self
    }

    /// Returns `true` when explicit allowlist mode is active (`allowed_tables` or `allowed_relations` non-empty).
    #[must_use]
    pub fn has_explicit_allowlist(&self) -> bool {
        !self.allowed_tables.is_empty() || !self.allowed_relations.is_empty()
    }

    /// Validates all structural, bounds, egress, and identifier invariants on [`SurrealConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`SurrealConfigError`] when any configuration constraint is violated.
    pub fn validate(&self) -> Result<(), SurrealConfigError> {
        if self.branch_id.trim().is_empty()
            || self
                .branch_id
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
        {
            return Err(SurrealConfigError::Invalid {
                field: "branch_id",
                reason: "must be non-empty [A-Za-z0-9._-] identifier".to_owned(),
            });
        }
        let (parsed_url, _) = resolve_endpoint_sql_url(
            &self.endpoint,
            self.sql_endpoint_mode,
            &self.namespace,
            &self.database,
        )?;
        if parsed_url.scheme() == "http" && !self.allow_insecure_http {
            return Err(SurrealConfigError::Invalid {
                field: "endpoint",
                reason: "cleartext http:// requires explicit allow_insecure_http = true (SEC-075)"
                    .to_owned(),
            });
        }
        validate_surreal_header_value(&self.namespace, "namespace")?;
        validate_surreal_header_value(&self.database, "database")?;
        if let Some(ref compat) = self.compatibility_version {
            if !matches!(compat.as_str(), "v2" | "v3" | "v4") {
                return Err(SurrealConfigError::Invalid {
                    field: "compatibility_version",
                    reason: "must be one of \"v2\", \"v3\", or \"v4\" (DATA-015)".to_owned(),
                });
            }
            if self.sql_endpoint_mode == SurrealSqlEndpointMode::PathScopedV4
                && matches!(compat.as_str(), "v2" | "v3")
            {
                return Err(SurrealConfigError::Invalid {
                    field: "sql_endpoint_mode",
                    reason: "path_scoped_v4 requires SurrealDB v4+ compatibility_version (cannot pair with v2/v3)".to_owned(),
                });
            }
        }
        if self.read_only_strict && !self.read_only {
            return Err(SurrealConfigError::Invalid {
                field: "read_only_strict",
                reason: "read_only_strict requires read_only = true (DATA-015)".to_owned(),
            });
        }
        if let Some(ms) = self.read_only_max_staleness_ms {
            if ms == 0 || ms > MAX_READ_ONLY_STALENESS_MS {
                return Err(SurrealConfigError::Invalid {
                    field: "read_only_max_staleness_ms",
                    reason: format!("must be in 1..={MAX_READ_ONLY_STALENESS_MS} ms (DATA-015)"),
                });
            }
            if !self.read_only {
                return Err(SurrealConfigError::Invalid {
                    field: "read_only_max_staleness_ms",
                    reason: "read_only_max_staleness_ms requires read_only = true (DATA-015)"
                        .to_owned(),
                });
            }
        }
        self.auth.validate()?;

        if !is_valid_surreal_ident(&self.tenant_field) {
            return Err(SurrealConfigError::Invalid {
                field: "tenant_field",
                reason: "must match [A-Za-z_][A-Za-z0-9_]* (1..=128 chars)".to_owned(),
            });
        }
        if self.max_rows == 0 || self.max_rows > MAX_ROWS_CAP {
            return Err(SurrealConfigError::Invalid {
                field: "max_rows",
                reason: format!("must be in 1..={MAX_ROWS_CAP}"),
            });
        }
        if self.max_depth == 0 || self.max_depth > HARD_MAX_DEPTH {
            return Err(SurrealConfigError::Invalid {
                field: "max_depth",
                reason: format!("must be in 1..={HARD_MAX_DEPTH} (GQL-040)"),
            });
        }
        if self.max_in_flight == 0 {
            return Err(SurrealConfigError::Invalid {
                field: "max_in_flight",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.max_batch_size == 0 {
            return Err(SurrealConfigError::Invalid {
                field: "max_batch_size",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.max_upstream_body_bytes == 0 {
            return Err(SurrealConfigError::Invalid {
                field: "max_upstream_body_bytes",
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.request_timeout.is_zero() {
            return Err(SurrealConfigError::Invalid {
                field: "request_timeout",
                reason: "must be non-zero".to_owned(),
            });
        }
        if self.tls_cert_secret.is_some() != self.tls_key_secret.is_some() {
            return Err(SurrealConfigError::Invalid {
                field: "tls_cert_secret",
                reason: "tls_cert_secret and tls_key_secret must both be set or both omitted"
                    .to_owned(),
            });
        }
        for table in &self.allowed_tables {
            if !is_valid_surreal_ident(table) {
                return Err(SurrealConfigError::Invalid {
                    field: "allowed_tables",
                    reason: format!("table `{table}` must match [A-Za-z_][A-Za-z0-9_]*"),
                });
            }
        }
        for rel in &self.allowed_relations {
            if !is_valid_surreal_ident(rel) {
                return Err(SurrealConfigError::Invalid {
                    field: "allowed_relations",
                    reason: format!("relation `{rel}` must match [A-Za-z_][A-Za-z0-9_]*"),
                });
            }
        }
        Ok(())
    }
}
