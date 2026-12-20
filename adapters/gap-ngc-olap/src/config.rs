//! Configuration and validation for `gap-ngc-olap` (`DATA-001`..`DATA-006`, `ADR-039`).

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use gap_net::TlsClientConfig;
use gap_sec::crypto::Ed25519VerifyingKey;
use gap_sec::egress::EgressPolicy;
use gap_sec::vault::{Redactor, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Hard upper bound on `max_result_rows` (`GQL-040`).
pub const MAX_RESULT_ROWS_CAP: usize = 1_000;

/// Hard upper bound on `max_insert_batch_rows` (`DATA-006`).
pub const MAX_INSERT_BATCH_ROWS_CAP: usize = 1_000;

/// Default ClickHouse HTTP `max_rows_to_read` setting (`DATA-002`).
pub const DEFAULT_MAX_ROWS_TO_READ: u64 = 100_000;

/// Default ClickHouse HTTP `max_bytes_to_read` setting (`100 MiB`, `DATA-002`).
pub const DEFAULT_MAX_BYTES_TO_READ: u64 = 100 * 1024 * 1024;

/// Default tenant isolation column (`DATA-004`, `INV-09`).
pub const DEFAULT_OLAP_TENANT_COLUMN: &str = "tenant_id";

/// Supported analytical SQL engine dialects (`DATA-001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OlapEngine {
    /// ClickHouse HTTP interface (`POST /?default_format=JSON&param_*=...`).
    #[default]
    ClickHouseHttp,
}

/// Scalar column types emitted in generated GAP GraphQL SDL and typed ClickHouse bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OlapScalarType {
    /// UTF-8 string (`String` / ClickHouse `String`).
    String,
    /// 64-bit signed integer (`String` matching ClickHouse `FORMAT JSON` 64-bit integer strings).
    Int64,
    /// 64-bit floating point (`Float` / ClickHouse `Float64`).
    Float64,
    /// Boolean (`Boolean` / ClickHouse `Bool`).
    Bool,
    /// Calendar date ISO `YYYY-MM-DD` (`String` / ClickHouse `Date`).
    Date,
    /// Timestamp (`DateTime` / ClickHouse `DateTime64(3)`).
    DateTime,
    /// Structured JSON (`JSON` / ClickHouse `JSON`).
    Json,
}

impl OlapScalarType {
    /// ClickHouse SQL parameter type suffix used in `{name:Type}` bindings (`DATA-004`).
    #[must_use]
    pub const fn clickhouse_param_type(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Int64 => "Int64",
            Self::Float64 => "Float64",
            Self::Bool => "Bool",
            Self::Date => "Date",
            Self::DateTime => "DateTime64(3)",
            Self::Json => "String",
        }
    }

    /// GraphQL SDL scalar name emitted in `Describe`.
    #[must_use]
    pub const fn graphql_type(self) -> &'static str {
        match self {
            Self::String | Self::Date | Self::Int64 => "String",
            Self::Float64 => "Float",
            Self::Bool => "Boolean",
            Self::DateTime => "DateTime",
            Self::Json => "JSON",
        }
    }
}

/// Typed column metadata for an OLAP table (`DATA-003`, `DATA-004`, `DATA-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlapColumnSpec {
    /// Column identifier (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
    pub name: String,
    /// Column scalar type.
    pub scalar_type: OlapScalarType,
    /// Whether the column may contain `null`.
    #[serde(default)]
    pub nullable: bool,
    /// Optional `@pii` masking marker.
    #[serde(default)]
    pub pii: bool,
}

impl OlapColumnSpec {
    /// Creates a non-nullable, non-PII [`OlapColumnSpec`].
    #[must_use]
    pub fn new(name: impl Into<String>, scalar_type: OlapScalarType) -> Self {
        Self {
            name: name.into(),
            scalar_type,
            nullable: false,
            pii: false,
        }
    }
}

/// Configured analytical table exposed as read operations (and optionally append-only inserts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlapTableSpec {
    /// SQL table name (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
    pub name: String,
    /// Optional explicit database overriding [`OlapConfig::database`].
    #[serde(default)]
    pub database: Option<String>,
    /// Tenant isolation column name (`INV-09`; default `"tenant_id"`).
    #[serde(default = "default_tenant_column")]
    pub tenant_column: String,
    /// Explicit opt-in for shared read-only small lookup/dimension tables without `tenant_id`.
    #[serde(default)]
    pub global_small_lookup: bool,
    /// Partition / primary cluster keys where at least one filter is mandatory (`DATA-003`).
    #[serde(default)]
    pub partition_keys: Vec<String>,
    /// Allow-listed selectable/filterable columns (`DATA-004`).
    pub columns: Vec<OlapColumnSpec>,
    /// Optional table description emitted on SDL fields.
    #[serde(default)]
    pub description: Option<String>,
}

fn default_tenant_column() -> String {
    DEFAULT_OLAP_TENANT_COLUMN.to_owned()
}

/// Outbound credential configuration for ClickHouse HTTP (`SEC-040`, `INV-15`).
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OlapAuthConfig {
    /// Anonymous local/dev access without credentials.
    #[default]
    None,
    /// ClickHouse `X-ClickHouse-User` + `X-ClickHouse-Key` from `Vault`.
    ClickHouseHeadersSecretRef {
        /// Database user name.
        user: String,
        /// Vault secret key holding the ClickHouse API/password key.
        key_secret: String,
    },
    /// Static `X-ClickHouse-User` + in-memory secret key (redacted in `Debug`).
    ClickHouseHeadersStatic {
        /// Database user name.
        user: String,
        /// ClickHouse key/password.
        key: String,
    },
    /// Generic HTTP header secret fetched from `Vault`.
    HeaderSecretRef {
        /// Header name (`Authorization` or `X-Api-Key`).
        header: String,
        /// Vault secret key.
        secret_ref: String,
    },
}

impl fmt::Debug for OlapAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "OlapAuthConfig::None"),
            Self::ClickHouseHeadersSecretRef { user, key_secret } => f
                .debug_struct("ClickHouseHeadersSecretRef")
                .field("user", user)
                .field("key_secret", key_secret)
                .finish(),
            Self::ClickHouseHeadersStatic { user, .. } => f
                .debug_struct("ClickHouseHeadersStatic")
                .field("user", user)
                .field("key", &"***")
                .finish(),
            Self::HeaderSecretRef { header, secret_ref } => f
                .debug_struct("HeaderSecretRef")
                .field("header", header)
                .field("secret_ref", secret_ref)
                .finish(),
        }
    }
}

/// Configuration for [`crate::OlapConnector`] (`DATA-001`..`DATA-006`, `ADR-039`).
#[derive(Clone)]
pub struct OlapConfig {
    /// Logical GAP branch ID.
    pub branch_id: String,
    /// Target analytical HTTP endpoint (e.g. `https://ch.internal:8443`).
    pub endpoint: String,
    /// Target database name (`default`).
    pub database: String,
    /// Engine dialect (`ClickHouseHttp`).
    pub engine: OlapEngine,
    /// Read-only default (`true` by default per `ADR-039` / `DATA-002`).
    pub read_only: bool,
    /// Explicit opt-in for batched append-only `INSERT ... FORMAT JSONEachRow` (`DATA-006`).
    pub allow_append_insert: bool,
    /// Allow-listed tables permitted as append-only `INSERT` targets (`DATA-006`).
    pub writable_tables: BTreeSet<String>,
    /// Maximum rows per append-only `INSERT` batch (`1..=1_000`, default `500`, `DATA-006`).
    pub max_insert_batch_rows: usize,
    /// Engine cap sent via ClickHouse `max_rows_to_read` (`DATA-002`).
    pub max_rows_to_read: u64,
    /// Engine cap sent via ClickHouse `max_bytes_to_read` (`DATA-002`).
    pub max_bytes_to_read: u64,
    /// Gateway response row limit (`<= 1_000`, `GQL-040`).
    pub max_result_rows: usize,
    /// Maximum batch size for `foreach` `IN` key batches.
    pub max_batch_keys: usize,
    /// Maximum byte size across a `foreach` stream (`NGC-027`).
    pub max_response_bytes: usize,
    /// Permit plaintext `http://` (must stay `false` outside dev/loopback, `ADR-033`).
    pub allow_insecure_http: bool,
    /// Outbound SSRF/private-IP policy (`ADR-033`, `SEC-075`).
    pub egress_policy: EgressPolicy,
    /// Optional pre-pinned socket address (`SEC-075`).
    pub pinned_addr: Option<SocketAddr>,
    /// Per-call HTTP timeout.
    pub timeout: Duration,
    /// Upstream authentication config.
    pub auth: OlapAuthConfig,
    /// Ed25519 key used to verify `ApprovalProof` on opt-in append-only writes (`NGC-032`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Optional rustls client TLS/mTLS configuration for `https://` endpoints (`ADR-033`, `SEC-075`).
    pub tls: Option<TlsClientConfig>,
    /// Configured analytical tables.
    pub tables: Vec<OlapTableSpec>,
}

impl fmt::Debug for OlapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OlapConfig")
            .field("branch_id", &self.branch_id)
            .field("database", &self.database)
            .field("engine", &self.engine)
            .field("read_only", &self.read_only)
            .field("allow_append_insert", &self.allow_append_insert)
            .field("writable_tables", &self.writable_tables)
            .field("max_insert_batch_rows", &self.max_insert_batch_rows)
            .field("max_rows_to_read", &self.max_rows_to_read)
            .field("max_bytes_to_read", &self.max_bytes_to_read)
            .field("max_result_rows", &self.max_result_rows)
            .field("tables_count", &self.tables.len())
            .finish()
    }
}

impl OlapConfig {
    /// Creates a hardened default read-only [`OlapConfig`] (`read_only = true`).
    #[must_use]
    pub fn new(
        branch_id: impl Into<String>,
        endpoint: impl Into<String>,
        tables: Vec<OlapTableSpec>,
    ) -> Self {
        Self {
            branch_id: branch_id.into(),
            endpoint: endpoint.into(),
            database: "default".to_owned(),
            engine: OlapEngine::ClickHouseHttp,
            read_only: true,
            allow_append_insert: false,
            writable_tables: BTreeSet::new(),
            max_insert_batch_rows: 500,
            max_rows_to_read: DEFAULT_MAX_ROWS_TO_READ,
            max_bytes_to_read: DEFAULT_MAX_BYTES_TO_READ,
            max_result_rows: MAX_RESULT_ROWS_CAP,
            max_batch_keys: 256,
            max_response_bytes: 4 * 1024 * 1024,
            allow_insecure_http: false,
            egress_policy: EgressPolicy::default(),
            pinned_addr: None,
            timeout: Duration::from_secs(30),
            auth: OlapAuthConfig::None,
            approval_verifying_key: None,
            tls: None,
            tables,
        }
    }

    /// Attaches a [`TlsClientConfig`] for `https://` ClickHouse endpoints (`ADR-033`, `SEC-075`).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Registers static secrets from config into `redactor` (`SEC-041`).
    pub fn register_secrets(&self, redactor: &Redactor) {
        if let OlapAuthConfig::ClickHouseHeadersStatic { key, .. } = &self.auth
            && !key.is_empty()
        {
            redactor.register_secret(&SecretString::new(key.clone()));
        }
    }

    /// Validates configuration invariants before building a connector (`DATA-001`..`DATA-006`).
    ///
    /// # Errors
    ///
    /// Returns [`OlapConfigError`] if URLs, identifiers, tenant/partition schemas, or read/write
    /// bounds violate protocol invariants.
    pub fn validate(&self) -> Result<(), OlapConfigError> {
        if self.branch_id.trim().is_empty() {
            return Err(OlapConfigError::InvalidField {
                field: "branch_id",
                reason: "branch_id must not be empty".to_owned(),
            });
        }
        validate_olap_ident(&self.database, "database")?;
        validate_endpoint_url(&self.endpoint, self.allow_insecure_http)?;

        if self.max_rows_to_read == 0 {
            return Err(OlapConfigError::InvalidField {
                field: "max_rows_to_read",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.max_bytes_to_read == 0 {
            return Err(OlapConfigError::InvalidField {
                field: "max_bytes_to_read",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.max_result_rows == 0 || self.max_result_rows > MAX_RESULT_ROWS_CAP {
            return Err(OlapConfigError::InvalidField {
                field: "max_result_rows",
                reason: format!("must be within 1..={MAX_RESULT_ROWS_CAP}"),
            });
        }
        if self.max_batch_keys == 0 || self.max_batch_keys > MAX_RESULT_ROWS_CAP {
            return Err(OlapConfigError::InvalidField {
                field: "max_batch_keys",
                reason: format!("must be within 1..={MAX_RESULT_ROWS_CAP}"),
            });
        }
        if self.max_insert_batch_rows == 0 || self.max_insert_batch_rows > MAX_INSERT_BATCH_ROWS_CAP
        {
            return Err(OlapConfigError::InvalidField {
                field: "max_insert_batch_rows",
                reason: format!("must be within 1..={MAX_INSERT_BATCH_ROWS_CAP}"),
            });
        }

        if self.allow_append_insert {
            if self.read_only {
                return Err(OlapConfigError::InvalidField {
                    field: "allow_append_insert",
                    reason: "requires read_only = false (DATA-006)".to_owned(),
                });
            }
            if self.writable_tables.is_empty() {
                return Err(OlapConfigError::InvalidField {
                    field: "writable_tables",
                    reason: "allow_append_insert = true requires non-empty writable_tables"
                        .to_owned(),
                });
            }
        }

        if self.tables.is_empty() {
            return Err(OlapConfigError::InvalidField {
                field: "tables",
                reason: "at least one analytical table must be configured".to_owned(),
            });
        }

        let mut seen_tables = BTreeSet::new();
        for tbl in &self.tables {
            validate_olap_ident(&tbl.name, "tables.name")?;
            if !seen_tables.insert(tbl.name.as_str()) {
                return Err(OlapConfigError::InvalidField {
                    field: "tables",
                    reason: format!("duplicate table `{}`", tbl.name),
                });
            }
            if let Some(ref db) = tbl.database {
                validate_olap_ident(db, "tables.database")?;
            }
            validate_olap_ident(&tbl.tenant_column, "tables.tenant_column")?;

            let mut seen_cols = BTreeSet::new();
            for col in &tbl.columns {
                validate_olap_ident(&col.name, "tables.columns.name")?;
                if !seen_cols.insert(col.name.as_str()) {
                    return Err(OlapConfigError::InvalidField {
                        field: "tables.columns",
                        reason: format!("duplicate column `{}` on table `{}`", col.name, tbl.name),
                    });
                }
            }

            if !tbl.global_small_lookup && !seen_cols.contains(tbl.tenant_column.as_str()) {
                return Err(OlapConfigError::InvalidField {
                    field: "tables.tenant_column",
                    reason: format!(
                        "table `{}` must declare tenant column `{}` unless global_small_lookup = true",
                        tbl.name, tbl.tenant_column
                    ),
                });
            }
            for pk in &tbl.partition_keys {
                validate_olap_ident(pk, "tables.partition_keys")?;
                if !seen_cols.contains(pk.as_str()) {
                    return Err(OlapConfigError::InvalidField {
                        field: "tables.partition_keys",
                        reason: format!(
                            "partition key `{pk}` is not declared on table `{}`",
                            tbl.name
                        ),
                    });
                }
            }
        }

        for wt in &self.writable_tables {
            validate_olap_ident(wt, "writable_tables")?;
            let Some(spec) = self.tables.iter().find(|t| t.name == *wt) else {
                return Err(OlapConfigError::InvalidField {
                    field: "writable_tables",
                    reason: format!("writable table `{wt}` is not declared in tables"),
                });
            };
            if spec.global_small_lookup {
                return Err(OlapConfigError::InvalidField {
                    field: "writable_tables",
                    reason: format!(
                        "writable table `{wt}` must enforce tenant isolation (cannot be global_small_lookup)"
                    ),
                });
            }
        }

        Ok(())
    }
}

/// Validates a ClickHouse identifier (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
///
/// # Errors
///
/// Returns [`OlapConfigError`] when empty, oversized, or containing non-identifier characters.
pub fn validate_olap_ident(ident: &str, field: &'static str) -> Result<(), OlapConfigError> {
    let bytes = ident.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !valid {
        return Err(OlapConfigError::InvalidField {
            field,
            reason: format!("invalid SQL identifier `{ident}`"),
        });
    }
    Ok(())
}

fn validate_endpoint_url(raw: &str, allow_insecure_http: bool) -> Result<(), OlapConfigError> {
    let parsed = Url::parse(raw).map_err(|_| OlapConfigError::InvalidField {
        field: "endpoint",
        reason: "invalid OLAP endpoint URL".to_owned(),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OlapConfigError::InvalidField {
            field: "endpoint",
            reason: "endpoint URL must not contain embedded userinfo (SEC-041)".to_owned(),
        });
    }
    if parsed.host_str().is_none() {
        return Err(OlapConfigError::InvalidField {
            field: "endpoint",
            reason: "endpoint URL must contain a host".to_owned(),
        });
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if allow_insecure_http => Ok(()),
        "http" => Err(OlapConfigError::InvalidField {
            field: "endpoint",
            reason: "plain http:// requires allow_insecure_http = true".to_owned(),
        }),
        other => Err(OlapConfigError::InvalidField {
            field: "endpoint",
            reason: format!("unsupported URL scheme `{other}`"),
        }),
    }
}

/// Errors produced when validating [`OlapConfig`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OlapConfigError {
    /// Configuration field violated a validation constraint.
    #[error("invalid OLAP config `{field}`: {reason}")]
    InvalidField {
        /// Config field name.
        field: &'static str,
        /// Sanitized validation error reason.
        reason: String,
    },
}
