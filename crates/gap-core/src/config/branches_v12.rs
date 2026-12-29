//! Extended v1.2a `BranchProtocol` sub-configurations (`Graphql`, `Sql`, `Grpc`, `Cli`, `Code`,
//! `Ndc`, `Olap`, `Surreal`) for `gap.toml` (`DATA-012`, `DATA-014`, `INV-15`).

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    BranchAuthSpec, ConfigError, SecretRef, check_auth, has_embedded_userinfo, invalid, is_hex64,
    is_http_url, is_postgres_url,
};

const fn default_true() -> bool {
    true
}

fn default_tenant_col() -> String {
    "tenant_id".to_owned()
}

fn default_olap_database() -> String {
    "default".to_owned()
}

fn is_valid_ident(ident: &str, max_len: usize) -> bool {
    !ident.is_empty()
        && ident.len() <= max_len
        && ident.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

fn check_rel_path(path_key: &str, raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.split('/').any(|seg| seg == "..")
    {
        return Err(invalid(
            path_key,
            "must be a non-empty relative path without `..` (relative to the directory of gap.toml)",
        ));
    }
    Ok(())
}

fn check_egress_allow(path_key: &str, entries: &[String]) -> Result<(), ConfigError> {
    if entries
        .iter()
        .any(|h| h.trim().is_empty() || h.chars().any(char::is_whitespace))
    {
        return Err(invalid(
            path_key,
            "egress_allow entries must be non-empty host[:port] values without whitespace",
        ));
    }
    Ok(())
}

fn check_tls_pair(
    path: &str,
    cert: Option<&SecretRef>,
    key: Option<&SecretRef>,
) -> Result<(), ConfigError> {
    if cert.is_some() != key.is_some() {
        return Err(invalid(
            format!("{path}.tls_cert_secret"),
            "tls_cert_secret and tls_key_secret must either both be set or both omitted (INV-15)",
        ));
    }
    Ok(())
}

fn check_opt_u32_min(
    path: &str,
    val: Option<u32>,
    min: u32,
    max: Option<u32>,
) -> Result<(), ConfigError> {
    if let Some(v) = val {
        if v < min {
            return Err(invalid(path, format!("must be at least {min}")));
        }
        if let Some(upper) = max
            && v > upper
        {
            return Err(invalid(path, format!("must be at most {upper}")));
        }
    }
    Ok(())
}

fn check_opt_u64_min(path: &str, val: Option<u64>, min: u64) -> Result<(), ConfigError> {
    if let Some(v) = val
        && v < min
    {
        return Err(invalid(path, format!("must be at least {min}")));
    }
    Ok(())
}

fn check_opt_usize_range(
    path: &str,
    val: Option<usize>,
    min: usize,
    max: Option<usize>,
) -> Result<(), ConfigError> {
    if let Some(v) = val {
        if v < min {
            return Err(invalid(path, format!("must be at least {min}")));
        }
        if let Some(upper) = max
            && v > upper
        {
            return Err(invalid(path, format!("must be at most {upper}")));
        }
    }
    Ok(())
}

// ---------- GraphQL ----------

/// Authentication mode for `[branches.graphql]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GraphqlAuthBranchKind {
    /// No upstream credentials.
    #[default]
    None,
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// Custom header (`name: <secret>`).
    ApiKey,
    /// Short-lived gateway-minted Hasura JWT (`GQLX-001`).
    HasuraClaims,
    /// RFC 8693 / OAuth2 client-credentials token exchange (`GQLX-002`).
    TokenExchange,
}

/// JWS algorithm for Hasura claims minting (`GQLX-001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HasuraJwtAlgSpec {
    /// Ed25519 asymmetric JWS (`EdDSA`).
    #[default]
    EdDsa,
    /// HMAC-SHA256 symmetric JWS (`HS256`).
    Hs256,
}

/// `[branches.graphql.auth]`: upstream authentication using [`SecretRef`] only (`INV-15`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GraphqlAuthBranchSpec {
    /// Upstream auth scheme.
    pub kind: GraphqlAuthBranchKind,
    /// Credential or signing-key [`SecretRef`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretRef>,
    /// Header name when `kind = "api_key"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// JWS signing algorithm when `kind = "hasura_claims"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<HasuraJwtAlgSpec>,
    /// Issuer claim when `kind = "hasura_claims"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Default Hasura role when `kind = "hasura_claims"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_role: Option<String>,
    /// Allowed Hasura roles when `kind = "hasura_claims"`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_roles: Vec<String>,
    /// Token TTL seconds (`1..=60`) for Hasura JWT minting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Token exchange endpoint URL (`https://...`) when `kind = "token_exchange"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// OAuth client id when `kind = "token_exchange"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// RFC 8707 audience when `kind = "token_exchange"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Optional space-delimited scope when `kind = "token_exchange"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Federated `foreach` batching mode for GraphQL upstreams (`GQLX-004`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GraphqlBatchKind {
    /// Apollo Federation `_entities` / aliased root calls.
    #[default]
    Entities,
    /// Hasura `{ <filter_arg>: { <key_field>: { _in: [...] } } }` batching.
    HasuraInFilter,
}

/// `[branches.graphql]`: upstream GraphQL API connector (`GQLX-001`..`GQLX-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphqlBranchSpec {
    /// Upstream GraphQL HTTP(S) endpoint URL without embedded credentials.
    pub endpoint: String,
    /// Optional GraphQL SDL file path relative to `gap.toml` (skips live introspection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_sdl_path: Option<String>,
    /// Enable Apollo Federation v2 `{ _service { sdl } }` discovery (`GQLX-003`).
    #[serde(default)]
    pub federation_v2_discovery: bool,
    /// Prefer `_entities` batching when upstream supports Federation.
    #[serde(default = "default_true")]
    pub prefer_federation_entities: bool,
    /// `foreach` batching strategy (`entities` or `hasura_in_filter`).
    #[serde(default)]
    pub batch_strategy: GraphqlBatchKind,
    /// Target query field when `batch_strategy = "hasura_in_filter"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hasura_query_field: Option<String>,
    /// Filter argument name for Hasura `_in` batching (default `"where"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hasura_filter_arg: Option<String>,
    /// Join key field inside Hasura `_in` filter (default `"id"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hasura_key_field: Option<String>,
    /// Reject mutations on this upstream GraphQL branch.
    #[serde(default)]
    pub read_only: bool,
    /// Permit cleartext `http://` outside loopback (`SEC-075`).
    #[serde(default)]
    pub allow_insecure: bool,
    /// Explicit outbound egress allow-list (`SEC-075`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Max concurrent upstream calls (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Max `foreach` keys per batch (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Advertised max page size (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    /// Default HTTP timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_timeout_ms: Option<u32>,
    /// Outbound upstream authentication (`SecretRef` only).
    #[serde(default)]
    pub auth: GraphqlAuthBranchSpec,
    /// Optional TLS CA certificate secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional client TLS certificate secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional client TLS private key secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
}

// ---------- SQL ----------

/// Relational SQL dialect (`CMP-052`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialectKind {
    /// SQLite 3.x.
    #[default]
    Sqlite,
    /// PostgreSQL 12+.
    Postgres,
}

/// Column scalar type (`CMP-050`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SqlColumnTypeKind {
    /// Text string.
    Text,
    /// 64-bit integer.
    Integer,
    /// 64-bit float.
    Float,
    /// Boolean.
    Boolean,
    /// UUID identifier.
    Uuid,
    /// Timestamp.
    Timestamp,
    /// Structured JSON.
    Json,
    /// Binary blob.
    Bytes,
}

/// Operation shape exposed by a configured SQL table (`CMP-050`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SqlOpKind {
    /// Single-row lookup by key columns.
    GetByKey,
    /// Paginated / filtered table scan.
    #[default]
    List,
}

/// Column descriptor for `[branches.sql.operations.columns]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlColumnSpec {
    /// SQL column name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub name: String,
    /// Mapped SQL scalar type.
    pub sql_type: SqlColumnTypeKind,
    /// Whether NULL values are permitted.
    #[serde(default)]
    pub nullable: bool,
}

/// Operation descriptor for `[branches.sql.operations]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlOperationSpec {
    /// GraphQL / NGC operation name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub name: String,
    /// Query shape (`list` or `get_by_key`).
    #[serde(default)]
    pub kind: SqlOpKind,
    /// Backing database table name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub table: String,
    /// Allow-listed selectable/filterable columns.
    pub columns: Vec<SqlColumnSpec>,
    /// Key column(s) used for `get_by_key` and `foreach` batching.
    pub key_columns: Vec<String>,
    /// Maximum returned rows per call (`1..=1_000`, default `100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_cap: Option<u32>,
    /// Statement timeout in milliseconds (`>= 1`, default `5_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_timeout_ms: Option<u64>,
}

/// `[branches.sql]`: parameterized relational database branch (`CMP-050`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SqlBranchSpec {
    /// SQL dialect (`sqlite` or `postgres`).
    #[serde(default)]
    pub dialect: SqlDialectKind,
    /// Database DSN or `:memory:` / SQLite path without embedded credentials (`INV-15`).
    pub dsn: String,
    /// Optional password [`SecretRef`] injected outside DSN strings (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_secret: Option<SecretRef>,
    /// Max concurrent queries (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Max `foreach` batch size (`1..=10_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Advertised max page size (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    /// Allow-listed SQL query operations.
    pub operations: Vec<SqlOperationSpec>,
}

// ---------- gRPC ----------

/// `[branches.grpc]`: dynamic Protobuf/gRPC branch (`spec/09-compat.md` §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrpcBranchSpec {
    /// gRPC endpoint URL (`http://` or `https://`, without inline credentials).
    pub endpoint: String,
    /// Compiled `FileDescriptorSet` file path relative to `gap.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_set_path: Option<String>,
    /// `.proto` file paths relative to `gap.toml`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proto_files: Vec<String>,
    /// Include directories for `proto_files`, relative to `gap.toml`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_dirs: Vec<String>,
    /// Query live gRPC Server Reflection when static descriptors are absent.
    #[serde(default)]
    pub use_server_reflection: bool,
    /// Service filter list when using Server Reflection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reflection_services: Vec<String>,
    /// Allow admin-trusted T0/T1 branches to elevate idempotent RPCs to `QUERY` (`ADR-015`).
    #[serde(default)]
    pub accept_idempotency_options: bool,
    /// Explicit unary methods approved as read-only queries (`pkg.Service/Method`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_query_methods: Vec<String>,
    /// Permit cleartext `http://` outside loopback (`SEC-075`).
    #[serde(default)]
    pub allow_insecure: bool,
    /// Explicit outbound egress allow-list (`SEC-075`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Max concurrent gRPC calls (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Max `foreach` batch size (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Advertised max page size (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    /// Default RPC deadline in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_timeout_ms: Option<u32>,
    /// Outbound credential (`SecretRef` only).
    #[serde(default)]
    pub auth: BranchAuthSpec,
}

// ---------- CLI ----------

/// Operation kind for `[branches.cli.operations]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CliOpKind {
    /// Read-only query.
    #[default]
    Query,
    /// Side-effecting mutation.
    Mutation,
}

/// Side-effect classification for CLI operations (`ADR-015`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CliSideEffectKind {
    /// Read-only.
    #[default]
    None,
    /// Reversible mutation.
    Reversible,
    /// Non-reversible mutation.
    Irreversible,
}

/// Per-operation argv binding for `[branches.cli.operations]` (`CMP-060`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CliOperationBranchSpec {
    /// Operation identifier exposed in `Describe`.
    pub name: String,
    /// `query` vs `mutation`.
    #[serde(default)]
    pub kind: CliOpKind,
    /// Side-effect level (`none`, `reversible`, `irreversible`).
    #[serde(default)]
    pub side_effect: CliSideEffectKind,
    /// Direct argv template tokens (e.g. `["status", "--format", "json"]`; never shell-expanded).
    #[serde(default)]
    pub args: Vec<String>,
    /// Human description emitted in SDL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether retries are safe.
    #[serde(default)]
    pub idempotent: bool,
    /// Whether `dry_run` is supported on mutations.
    #[serde(default)]
    pub supports_dry_run: bool,
    /// Per-invocation timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// `[branches.cli]`: sandboxed, sha256-pinned local binary connector (`CMP-060`, `SEC-061`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CliBranchSpec {
    /// Absolute path to the allow-listed executable binary (`SEC-061`).
    pub command: String,
    /// Pinned 64-hex `sha256` digest of the executable.
    pub sha256: String,
    /// Path to a GraphQL SDL file relative to `gap.toml` describing operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_sdl_path: Option<String>,
    /// Inline GraphQL SDL snippet when `schema_sdl_path` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_sdl: Option<String>,
    /// Environment variable keys permitted into child sandbox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_allowlist: Vec<String>,
    /// Optional internal bearer secret (`SecretRef`) shared between gateway & connector (`NGC-082`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_auth_secret: Option<SecretRef>,
    /// Allow-listed CLI operations.
    pub operations: Vec<CliOperationBranchSpec>,
}

// ---------- Code ----------

/// `[branches.code]`: native repository source/documentation graph branch (`ING-060`, `KGR-001`..`KGR-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeBranchSpec {
    /// Stable repository slug used in node IDs.
    pub repo_id: String,
    /// Repository directory path relative to `gap.toml` (or `"."`).
    pub root_dir: String,
    /// Optional SCIP/LSIF JSON paths relative to `gap.toml`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scip_paths: Vec<String>,
    /// Index file-watcher debounce interval in milliseconds (`>= 1`, default `500`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debounce_ms: Option<u64>,
    /// Run initial index scan on server startup (default `true`).
    #[serde(default = "default_true")]
    pub index_on_startup: bool,
    /// Indexing and retrieval strategy (`vectorless` default, `KGR-002`).
    #[serde(default)]
    pub retrieval_mode: super::RetrievalMode,
    /// Optional language allow-list filtering enabled AST grammars (empty = all compiled grammars, `KGR-001`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_languages: Vec<String>,
    /// Optional sha256-pinned external grammar plugin executables (`KGR-010`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_grammar_plugins: Vec<super::ExternalGrammarPluginSpec>,
    /// Optional sha256-pinned pure-compute WASM grammar plugins (`KGR-014`..`KGR-016`, `ADR-067`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wasm_grammar_plugins: Vec<super::WasmGrammarPluginSpec>,
}

// ---------- NDC v0.2 ----------

/// `[branches.ndc]`: Hasura v3 OpenDD / Native Data Connector v0.2 branch (`NDC-001`..`NDC-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NdcBranchSpec {
    /// NDC v0.2 HTTP(S) base URL without embedded credentials (`INV-15`).
    pub endpoint: String,
    /// Permit cleartext `http://` outside loopback (`SEC-075`).
    #[serde(default)]
    pub allow_insecure: bool,
    /// Explicit outbound egress allow-list (`SEC-075`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Tenant isolation column enforced on every collection query (`INV-09`).
    #[serde(default = "default_tenant_col")]
    pub tenant_column: String,
    /// Global read-only collections explicitly exempt from per-tenant predicate injection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_read_only_collections: Vec<String>,
    /// Read-only posture (`true` by default).
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// Hard upper bound per `POST /query` (`1..=1_000`, `NDC-005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u32>,
    /// Maximum `variables[]` batch size for `foreach` (`>= 1`, `NDC-003`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Max concurrent upstream requests (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Per-request HTTP timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Outbound upstream authentication (`SecretRef` only).
    #[serde(default)]
    pub auth: BranchAuthSpec,
    /// Optional TLS CA certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional client TLS certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional client TLS private key secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
}

// ---------- OLAP ----------

/// Analytical SQL engine dialect (`DATA-001`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OlapEngineKind {
    /// ClickHouse HTTP interface.
    #[default]
    ClickhouseHttp,
}

/// Scalar types supported by `[branches.olap.tables.columns]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OlapScalarBranchKind {
    /// UTF-8 string.
    String,
    /// 64-bit signed integer.
    Int64,
    /// 64-bit float.
    Float64,
    /// Boolean.
    Bool,
    /// Calendar date.
    Date,
    /// Timestamp.
    DateTime,
    /// Structured JSON.
    Json,
}

/// Column definition inside `[branches.olap.tables.columns]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OlapColumnBranchSpec {
    /// Column identifier (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
    pub name: String,
    /// Column scalar type.
    pub scalar_type: OlapScalarBranchKind,
    /// Whether the column allows `null`.
    #[serde(default)]
    pub nullable: bool,
    /// Marks `@pii` for gateway masking (`SEC-050`).
    #[serde(default)]
    pub pii: bool,
}

/// Configured analytical table under `[branches.olap.tables]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OlapTableBranchSpec {
    /// Analytical SQL table name.
    pub name: String,
    /// Optional explicit database overriding `[branches.olap].database`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// Tenant isolation column (`"tenant_id"` by default, `INV-09`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_column: Option<String>,
    /// Explicit opt-in for small shared dimension lookups without `tenant_id`.
    #[serde(default)]
    pub global_small_lookup: bool,
    /// Mandatory partition / primary keys enforced before dispatch (`DATA-003`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partition_keys: Vec<String>,
    /// Allow-listed columns exposed on SDL (`DATA-004`).
    pub columns: Vec<OlapColumnBranchSpec>,
    /// Optional table description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Authentication scheme for `[branches.olap.auth]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OlapAuthBranchKind {
    /// Unauthenticated (dev / local network).
    #[default]
    None,
    /// ClickHouse `X-ClickHouse-User` + `X-ClickHouse-Key` from `SecretRef`.
    ClickhouseHeaders,
    /// Custom HTTP header from `SecretRef`.
    Header,
}

/// `[branches.olap.auth]`: ClickHouse credential settings using [`SecretRef`] only (`INV-15`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OlapAuthBranchSpec {
    /// Credential mechanism.
    pub kind: OlapAuthBranchKind,
    /// ClickHouse user name when `kind = "clickhouse_headers"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Custom header name when `kind = "header"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Password / API key [`SecretRef`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretRef>,
}

/// `[branches.olap]`: guarded analytical OLAP branch (`DATA-001`..`DATA-006`, `ADR-039`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OlapBranchSpec {
    /// Analytical SQL engine (`clickhouse_http`).
    #[serde(default)]
    pub engine: OlapEngineKind,
    /// Backend HTTP(S) endpoint URL without embedded credentials (`INV-15`).
    pub endpoint: String,
    /// Default analytical database name.
    #[serde(default = "default_olap_database")]
    pub database: String,
    /// Read-only default (`true` by default per `ADR-039`, `DATA-002`).
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// Explicit opt-in for batched append-only `INSERT FORMAT JSONEachRow` (`DATA-006`).
    #[serde(default)]
    pub allow_append_insert: bool,
    /// Allow-listed target tables when `allow_append_insert = true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable_tables: Vec<String>,
    /// Maximum rows per append-only INSERT batch (`1..=1_000`, `DATA-006`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_insert_batch_rows: Option<usize>,
    /// ClickHouse `max_rows_to_read` query setting (`>= 1`, `DATA-002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows_to_read: Option<u64>,
    /// ClickHouse `max_bytes_to_read` query setting (`>= 1`, `DATA-002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_to_read: Option<u64>,
    /// Gateway response row limit (`1..=1_000`, `GQL-040`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_result_rows: Option<usize>,
    /// Maximum `foreach` `IN` key batch (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_keys: Option<usize>,
    /// Permit cleartext `http://` outside loopback (`SEC-075`).
    #[serde(default)]
    pub allow_insecure: bool,
    /// Explicit outbound egress allow-list (`SEC-075`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Per-call HTTP timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Outbound ClickHouse authentication (`SecretRef` only).
    #[serde(default)]
    pub auth: OlapAuthBranchSpec,
    /// Optional TLS CA certificate secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional client TLS certificate secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional client TLS private key secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
    /// Allow-listed analytical tables.
    pub tables: Vec<OlapTableBranchSpec>,
}

// ---------- SurrealDB ----------

/// Authentication mode for `[branches.surreal.auth]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SurrealAuthBranchKind {
    /// Unauthenticated local dev.
    #[default]
    None,
    /// HTTP Basic auth (`username`/`username_secret` + password `secret`).
    Basic,
    /// HTTP Bearer token.
    Bearer,
    /// SurrealDB JWT token.
    Jwt,
}

/// `[branches.surreal.auth]`: credentials via [`SecretRef`] only (`INV-15`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SurrealAuthBranchSpec {
    /// Auth scheme.
    pub kind: SurrealAuthBranchKind,
    /// Non-secret username when `kind = "basic"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional username [`SecretRef`] when `kind = "basic"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_secret: Option<SecretRef>,
    /// Password / bearer / JWT [`SecretRef`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretRef>,
}

/// `[branches.surreal]` HTTP SQL endpoint routing mode (`DATA-015`, `ADR-040`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SurrealSqlEndpointModeConfig {
    /// Header-scoped `POST /sql` with `surreal-ns` and `surreal-db` headers (v3.x and v4.x).
    #[default]
    HeaderScoped,
    /// SurrealDB v4.x path-scoped `POST /ns/{ns}/db/{db}/sql` with validated ASCII identifiers.
    PathScopedV4,
}

/// `[branches.surreal]`: BSL-free SurrealDB 3.x / 4.x HTTP `/sql` branch (`DATA-007`..`DATA-011`, `DATA-015`, `ADR-040`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SurrealBranchSpec {
    /// SurrealDB 3.x / 4.x HTTP(S) base URL without embedded credentials (`INV-15`).
    pub endpoint: String,
    /// Target `surreal-ns` namespace (`DATA-008`).
    pub namespace: String,
    /// Target `surreal-db` database (`DATA-008`).
    pub database: String,
    /// Mandatory tenant isolation field (`"tenant_id"` by default, `DATA-009`).
    #[serde(default = "default_tenant_col")]
    pub tenant_field: String,
    /// Maximum returned rows (`1..=1_000`, `DATA-011`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u32>,
    /// Maximum `RELATE` traversal depth (`1..=16`, `DATA-011`, `GQL-040`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u8>,
    /// Max `foreach` `INSIDE $ids` batch size (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Max concurrent upstream requests (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Per-call HTTP timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Reject `Mutate` when `true` (default `true`).
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// Permit cleartext `http://` outside loopback (`SEC-075`).
    #[serde(default)]
    pub allow_insecure: bool,
    /// Explicit outbound egress allow-list (`SEC-075`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Outbound upstream authentication (`SecretRef` only).
    #[serde(default)]
    pub auth: SurrealAuthBranchSpec,
    /// Optional TLS CA certificate secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional client TLS certificate secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional client TLS private key secret reference (`INV-15`, `SEC-075`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
    /// SurrealDB HTTP `/sql` routing mode (`header_scoped` or `path_scoped_v4`, `DATA-015`).
    #[serde(default)]
    pub sql_endpoint_mode: SurrealSqlEndpointModeConfig,
    /// Optional explicit SurrealDB wire compatibility target (`"v2"`, `"v3"`, or `"v4"`, `DATA-015`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility_version: Option<String>,
    /// Enforce strict read-only session header on SurrealDB v4+ replicas (`DATA-015`).
    #[serde(default)]
    pub read_only_strict: bool,
    /// Optional maximum stale-read window in milliseconds (`1..=60_000`, `DATA-015`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_max_staleness_ms: Option<u64>,
}

// ---------- Validation ----------

pub(super) fn check_graphql(path: &str, spec: &GraphqlBranchSpec) -> Result<(), ConfigError> {
    if !is_http_url(&spec.endpoint) || has_embedded_userinfo(&spec.endpoint) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be an http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    if let Some(ref p) = spec.schema_sdl_path {
        check_rel_path(&format!("{path}.schema_sdl_path"), p)?;
    }
    check_egress_allow(&format!("{path}.egress_allow"), &spec.egress_allow)?;
    check_opt_u32_min(
        &format!("{path}.max_in_flight"),
        spec.max_in_flight,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_batch_size"),
        spec.max_batch_size,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_page_size"),
        spec.max_page_size,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.default_timeout_ms"),
        spec.default_timeout_ms,
        1,
        None,
    )?;
    check_tls_pair(
        path,
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
    )?;
    match spec.auth.kind {
        GraphqlAuthBranchKind::None => {
            if spec.auth.secret.is_some() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "a secret is set but auth.kind is \"none\"",
                ));
            }
        }
        GraphqlAuthBranchKind::Bearer => {
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"bearer\" needs a secret reference",
                ));
            }
        }
        GraphqlAuthBranchKind::ApiKey => {
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"api_key\" needs a secret reference",
                ));
            }
            match spec.auth.name.as_deref() {
                None | Some("") => {
                    return Err(invalid(
                        format!("{path}.auth.name"),
                        "auth.kind = \"api_key\" needs the HTTP header name",
                    ));
                }
                Some(name) => {
                    super::check_http_header_name(&format!("{path}.auth.name"), name)?;
                }
            }
        }
        GraphqlAuthBranchKind::HasuraClaims => {
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"hasura_claims\" needs signing key secret reference",
                ));
            }
            if spec.auth.default_role.as_deref().is_none_or(str::is_empty) {
                return Err(invalid(
                    format!("{path}.auth.default_role"),
                    "auth.kind = \"hasura_claims\" needs default_role",
                ));
            }
            if let Some(ttl) = spec.auth.ttl_secs
                && (ttl == 0 || ttl > 60)
            {
                return Err(invalid(
                    format!("{path}.auth.ttl_secs"),
                    "hasura_claims ttl_secs must be in 1..=60",
                ));
            }
        }
        GraphqlAuthBranchKind::TokenExchange => {
            if spec
                .auth
                .token_endpoint
                .as_deref()
                .is_none_or(|u| !is_http_url(u) || has_embedded_userinfo(u))
            {
                return Err(invalid(
                    format!("{path}.auth.token_endpoint"),
                    "auth.kind = \"token_exchange\" needs an http:// or https:// token_endpoint without embedded userinfo",
                ));
            }
            if spec.auth.client_id.as_deref().is_none_or(str::is_empty) {
                return Err(invalid(
                    format!("{path}.auth.client_id"),
                    "auth.kind = \"token_exchange\" needs client_id",
                ));
            }
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"token_exchange\" needs client secret reference",
                ));
            }
            if spec.auth.audience.as_deref().is_none_or(str::is_empty) {
                return Err(invalid(
                    format!("{path}.auth.audience"),
                    "auth.kind = \"token_exchange\" needs RFC 8707 audience",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn check_sql(path: &str, spec: &SqlBranchSpec) -> Result<(), ConfigError> {
    if spec.dsn.trim().is_empty() || spec.dsn.contains('\0') || has_embedded_userinfo(&spec.dsn) {
        return Err(invalid(
            format!("{path}.dsn"),
            "must be a non-empty SQLite path/`:memory:` or PostgreSQL URL without embedded credentials or NUL bytes (INV-15)",
        ));
    }
    if spec.dialect == SqlDialectKind::Sqlite {
        let trimmed = spec.dsn.trim();
        let without_scheme = if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("sqlite:"))
        {
            &trimmed[7..]
        } else if trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("file:"))
        {
            &trimmed[5..]
        } else {
            trimmed
        };
        let path_part = without_scheme
            .split(['?', '#'])
            .next()
            .unwrap_or(without_scheme);
        if super::super::str_has_parent_dir_or_nul(path_part) {
            return Err(invalid(
                format!("{path}.dsn"),
                "SQLite dsn path must not contain `..` path traversal or NUL bytes",
            ));
        }
    }
    if spec.dialect == SqlDialectKind::Postgres
        && !(is_postgres_url(&spec.dsn) || spec.dsn.trim().eq_ignore_ascii_case(":memory:"))
    {
        return Err(invalid(
            format!("{path}.dsn"),
            "postgres dialect requires a postgres:// or postgresql:// URL",
        ));
    }
    check_opt_u32_min(
        &format!("{path}.max_in_flight"),
        spec.max_in_flight,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_batch_size"),
        spec.max_batch_size,
        1,
        Some(10_000),
    )?;
    check_opt_u32_min(
        &format!("{path}.max_page_size"),
        spec.max_page_size,
        1,
        None,
    )?;
    if spec.operations.is_empty() {
        return Err(invalid(
            format!("{path}.operations"),
            "sql branch requires at least one allow-listed operation",
        ));
    }
    for (idx, op) in spec.operations.iter().enumerate() {
        let op_path = format!("{path}.operations[{idx}]");
        if !is_valid_ident(&op.name, 64) {
            return Err(invalid(
                format!("{op_path}.name"),
                "must be a valid [A-Za-z_][A-Za-z0-9_]* identifier",
            ));
        }
        if !is_valid_ident(&op.table, 64) {
            return Err(invalid(
                format!("{op_path}.table"),
                "must be a valid [A-Za-z_][A-Za-z0-9_]* identifier",
            ));
        }
        if op.columns.is_empty() {
            return Err(invalid(
                format!("{op_path}.columns"),
                "must declare at least one column",
            ));
        }
        let mut col_names = BTreeSet::new();
        for (cidx, col) in op.columns.iter().enumerate() {
            if !is_valid_ident(&col.name, 64) {
                return Err(invalid(
                    format!("{op_path}.columns[{cidx}].name"),
                    "must be a valid [A-Za-z_][A-Za-z0-9_]* identifier",
                ));
            }
            col_names.insert(col.name.as_str());
        }
        if op.key_columns.is_empty()
            || op
                .key_columns
                .iter()
                .any(|k| !col_names.contains(k.as_str()))
        {
            return Err(invalid(
                format!("{op_path}.key_columns"),
                "must be non-empty and reference declared columns",
            ));
        }
        check_opt_u32_min(&format!("{op_path}.row_cap"), op.row_cap, 1, Some(1_000))?;
        check_opt_u64_min(
            &format!("{op_path}.statement_timeout_ms"),
            op.statement_timeout_ms,
            1,
        )?;
    }
    Ok(())
}

pub(super) fn check_grpc(path: &str, spec: &GrpcBranchSpec) -> Result<(), ConfigError> {
    if !is_http_url(&spec.endpoint) || has_embedded_userinfo(&spec.endpoint) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be an http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    if let Some(ref p) = spec.descriptor_set_path {
        check_rel_path(&format!("{path}.descriptor_set_path"), p)?;
    }
    for (idx, p) in spec.proto_files.iter().enumerate() {
        check_rel_path(&format!("{path}.proto_files[{idx}]"), p)?;
    }
    for (idx, p) in spec.include_dirs.iter().enumerate() {
        check_rel_path(&format!("{path}.include_dirs[{idx}]"), p)?;
    }
    if spec.descriptor_set_path.is_none()
        && spec.proto_files.is_empty()
        && !spec.use_server_reflection
    {
        return Err(invalid(
            format!("{path}.descriptor_set_path"),
            "must provide descriptor_set_path, proto_files, or use_server_reflection = true",
        ));
    }
    check_egress_allow(&format!("{path}.egress_allow"), &spec.egress_allow)?;
    check_opt_u32_min(
        &format!("{path}.max_in_flight"),
        spec.max_in_flight,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_batch_size"),
        spec.max_batch_size,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_page_size"),
        spec.max_page_size,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.default_timeout_ms"),
        spec.default_timeout_ms,
        1,
        None,
    )?;
    check_auth(path, &spec.auth)
}

pub(super) fn check_cli(path: &str, spec: &CliBranchSpec) -> Result<(), ConfigError> {
    if !spec.command.starts_with('/') || spec.command.contains('\0') {
        return Err(invalid(
            format!("{path}.command"),
            "cli command must be an absolute executable path without NUL bytes",
        ));
    }
    if !is_hex64(&spec.sha256) {
        return Err(invalid(
            format!("{path}.sha256"),
            "cli sha256 must be the pinned 64-hex-character digest of the executable",
        ));
    }
    if let Some(ref p) = spec.schema_sdl_path {
        check_rel_path(&format!("{path}.schema_sdl_path"), p)?;
    }
    if spec.operations.is_empty() {
        return Err(invalid(
            format!("{path}.operations"),
            "cli branch requires at least one allow-listed operation",
        ));
    }
    let mut names = BTreeSet::new();
    for (idx, op) in spec.operations.iter().enumerate() {
        let op_path = format!("{path}.operations[{idx}]");
        if !is_valid_ident(&op.name, 64) {
            return Err(invalid(
                format!("{op_path}.name"),
                "must be a valid [A-Za-z_][A-Za-z0-9_]* identifier",
            ));
        }
        if !names.insert(op.name.as_str()) {
            return Err(invalid(
                format!("{op_path}.name"),
                "duplicate CLI operation",
            ));
        }
        check_opt_u64_min(&format!("{op_path}.timeout_ms"), op.timeout_ms, 1)?;
    }
    Ok(())
}

pub(super) fn check_code(path: &str, spec: &CodeBranchSpec) -> Result<(), ConfigError> {
    if spec.repo_id.trim().is_empty() || spec.repo_id.chars().any(char::is_whitespace) {
        return Err(invalid(
            format!("{path}.repo_id"),
            "repo_id must be a non-empty slug without whitespace",
        ));
    }
    check_rel_path(&format!("{path}.root_dir"), &spec.root_dir)?;
    for (idx, scip) in spec.scip_paths.iter().enumerate() {
        check_rel_path(&format!("{path}.scip_paths[{idx}]"), scip)?;
    }
    for (idx, lang) in spec.enabled_languages.iter().enumerate() {
        if lang.trim().is_empty() || lang.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid(
                format!("{path}.enabled_languages[{idx}]"),
                "language slug must be non-empty without whitespace or control chars (KGR-001)",
            ));
        }
    }
    super::check_external_grammar_plugins(path, &spec.external_grammar_plugins)?;
    super::check_wasm_grammar_plugins(path, &spec.wasm_grammar_plugins)?;
    check_opt_u64_min(&format!("{path}.debounce_ms"), spec.debounce_ms, 1)
}

pub(super) fn check_ndc(path: &str, spec: &NdcBranchSpec) -> Result<(), ConfigError> {
    if !is_http_url(&spec.endpoint) || has_embedded_userinfo(&spec.endpoint) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be an http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    if !is_valid_ident(&spec.tenant_column, 64) {
        return Err(invalid(
            format!("{path}.tenant_column"),
            "must be a valid [A-Za-z_][A-Za-z0-9_]* identifier",
        ));
    }
    check_egress_allow(&format!("{path}.egress_allow"), &spec.egress_allow)?;
    check_opt_u32_min(&format!("{path}.max_rows"), spec.max_rows, 1, Some(1_000))?;
    check_opt_u32_min(
        &format!("{path}.max_batch_size"),
        spec.max_batch_size,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_in_flight"),
        spec.max_in_flight,
        1,
        None,
    )?;
    check_opt_u64_min(&format!("{path}.timeout_ms"), spec.timeout_ms, 1)?;
    check_tls_pair(
        path,
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
    )?;
    check_auth(path, &spec.auth)
}

pub(super) fn check_olap(path: &str, spec: &OlapBranchSpec) -> Result<(), ConfigError> {
    if !is_http_url(&spec.endpoint) || has_embedded_userinfo(&spec.endpoint) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be an http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    if !is_valid_ident(&spec.database, 64) {
        return Err(invalid(
            format!("{path}.database"),
            "must be a valid [A-Za-z_][A-Za-z0-9_]{0,63} identifier",
        ));
    }
    check_egress_allow(&format!("{path}.egress_allow"), &spec.egress_allow)?;
    check_opt_usize_range(
        &format!("{path}.max_insert_batch_rows"),
        spec.max_insert_batch_rows,
        1,
        Some(1_000),
    )?;
    check_opt_u64_min(
        &format!("{path}.max_rows_to_read"),
        spec.max_rows_to_read,
        1,
    )?;
    check_opt_u64_min(
        &format!("{path}.max_bytes_to_read"),
        spec.max_bytes_to_read,
        1,
    )?;
    check_opt_usize_range(
        &format!("{path}.max_result_rows"),
        spec.max_result_rows,
        1,
        Some(1_000),
    )?;
    check_opt_usize_range(
        &format!("{path}.max_batch_keys"),
        spec.max_batch_keys,
        1,
        None,
    )?;
    check_opt_u64_min(&format!("{path}.timeout_ms"), spec.timeout_ms, 1)?;
    check_tls_pair(
        path,
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
    )?;
    match spec.auth.kind {
        OlapAuthBranchKind::None => {
            if spec.auth.secret.is_some() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "a secret is set but auth.kind is \"none\"",
                ));
            }
        }
        OlapAuthBranchKind::ClickhouseHeaders => {
            if spec.auth.user.as_deref().is_none_or(str::is_empty) {
                return Err(invalid(
                    format!("{path}.auth.user"),
                    "auth.kind = \"clickhouse_headers\" needs user",
                ));
            }
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"clickhouse_headers\" needs key secret reference",
                ));
            }
        }
        OlapAuthBranchKind::Header => {
            match spec.auth.name.as_deref() {
                None | Some("") => {
                    return Err(invalid(
                        format!("{path}.auth.name"),
                        "auth.kind = \"header\" needs header name",
                    ));
                }
                Some(name) => {
                    super::check_http_header_name(&format!("{path}.auth.name"), name)?;
                }
            }
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"header\" needs secret reference",
                ));
            }
        }
    }
    if spec.tables.is_empty() {
        return Err(invalid(
            format!("{path}.tables"),
            "olap branch requires at least one allow-listed table",
        ));
    }
    let mut table_names = BTreeSet::new();
    for (idx, tbl) in spec.tables.iter().enumerate() {
        let tbl_path = format!("{path}.tables[{idx}]");
        if !is_valid_ident(&tbl.name, 64) {
            return Err(invalid(
                format!("{tbl_path}.name"),
                "must be a valid [A-Za-z_][A-Za-z0-9_]{0,63} identifier",
            ));
        }
        table_names.insert(tbl.name.as_str());
        if let Some(ref db) = tbl.database
            && !is_valid_ident(db, 64)
        {
            return Err(invalid(
                format!("{tbl_path}.database"),
                "must be a valid [A-Za-z_][A-Za-z0-9_]{0,63} identifier",
            ));
        }
        if let Some(ref tc) = tbl.tenant_column
            && !is_valid_ident(tc, 64)
        {
            return Err(invalid(
                format!("{tbl_path}.tenant_column"),
                "must be a valid [A-Za-z_][A-Za-z0-9_]{0,63} identifier",
            ));
        }
        if tbl.columns.is_empty() {
            return Err(invalid(
                format!("{tbl_path}.columns"),
                "table must declare at least one column",
            ));
        }
        let mut col_names = BTreeSet::new();
        for (cidx, col) in tbl.columns.iter().enumerate() {
            if !is_valid_ident(&col.name, 64) {
                return Err(invalid(
                    format!("{tbl_path}.columns[{cidx}].name"),
                    "must be a valid [A-Za-z_][A-Za-z0-9_]{0,63} identifier",
                ));
            }
            col_names.insert(col.name.as_str());
        }
        for pk in &tbl.partition_keys {
            if !col_names.contains(pk.as_str()) {
                return Err(invalid(
                    format!("{tbl_path}.partition_keys"),
                    format!("partition key `{pk}` must appear in table columns"),
                ));
            }
        }
    }
    if spec.allow_append_insert {
        if spec.read_only {
            return Err(invalid(
                format!("{path}.allow_append_insert"),
                "allow_append_insert = true requires read_only = false (DATA-006, ADR-039)",
            ));
        }
        if spec.writable_tables.is_empty()
            || spec
                .writable_tables
                .iter()
                .any(|t| !table_names.contains(t.as_str()))
        {
            return Err(invalid(
                format!("{path}.writable_tables"),
                "allow_append_insert = true requires non-empty writable_tables referencing declared tables",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_surreal(path: &str, spec: &SurrealBranchSpec) -> Result<(), ConfigError> {
    if !is_http_url(&spec.endpoint) || has_embedded_userinfo(&spec.endpoint) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be an http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    if spec.namespace.trim().is_empty() {
        return Err(invalid(
            format!("{path}.namespace"),
            "surreal namespace must not be empty",
        ));
    }
    if spec.database.trim().is_empty() {
        return Err(invalid(
            format!("{path}.database"),
            "surreal database must not be empty",
        ));
    }
    if !is_valid_ident(&spec.tenant_field, 64) {
        return Err(invalid(
            format!("{path}.tenant_field"),
            "must be a valid [A-Za-z_][A-Za-z0-9_]{0,63} identifier",
        ));
    }
    check_egress_allow(&format!("{path}.egress_allow"), &spec.egress_allow)?;
    check_opt_u32_min(&format!("{path}.max_rows"), spec.max_rows, 1, Some(1_000))?;
    if let Some(depth) = spec.max_depth
        && (depth == 0 || depth > 16)
    {
        return Err(invalid(
            format!("{path}.max_depth"),
            "surreal max_depth must be in 1..=16 (DATA-011, GQL-040)",
        ));
    }
    check_opt_u32_min(
        &format!("{path}.max_batch_size"),
        spec.max_batch_size,
        1,
        None,
    )?;
    check_opt_u32_min(
        &format!("{path}.max_in_flight"),
        spec.max_in_flight,
        1,
        None,
    )?;
    check_opt_u64_min(&format!("{path}.timeout_ms"), spec.timeout_ms, 1)?;
    if spec.sql_endpoint_mode == SurrealSqlEndpointModeConfig::PathScopedV4 {
        let valid_path_seg = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        if !valid_path_seg(&spec.namespace) {
            return Err(invalid(
                format!("{path}.namespace"),
                "path_scoped_v4 requires 1..=128 ASCII [A-Za-z0-9_-] characters in namespace (DATA-015)",
            ));
        }
        if !valid_path_seg(&spec.database) {
            return Err(invalid(
                format!("{path}.database"),
                "path_scoped_v4 requires 1..=128 ASCII [A-Za-z0-9_-] characters in database (DATA-015)",
            ));
        }
    }
    if let Some(ref compat) = spec.compatibility_version {
        if !matches!(compat.as_str(), "v2" | "v3" | "v4") {
            return Err(invalid(
                format!("{path}.compatibility_version"),
                "must be \"v2\", \"v3\", or \"v4\" (DATA-015)",
            ));
        }
        if spec.sql_endpoint_mode == SurrealSqlEndpointModeConfig::PathScopedV4
            && matches!(compat.as_str(), "v2" | "v3")
        {
            return Err(invalid(
                format!("{path}.sql_endpoint_mode"),
                "path_scoped_v4 requires SurrealDB v4+ (cannot combine with compatibility_version v2/v3)",
            ));
        }
    }
    if spec.read_only_strict && !spec.read_only {
        return Err(invalid(
            format!("{path}.read_only_strict"),
            "read_only_strict requires read_only = true (DATA-015)",
        ));
    }
    if let Some(max_stale) = spec.read_only_max_staleness_ms {
        if max_stale == 0 || max_stale > 60_000 {
            return Err(invalid(
                format!("{path}.read_only_max_staleness_ms"),
                "must be in 1..=60_000 ms (DATA-015)",
            ));
        }
        if !spec.read_only {
            return Err(invalid(
                format!("{path}.read_only_max_staleness_ms"),
                "read_only_max_staleness_ms requires read_only = true (DATA-015)",
            ));
        }
    }
    check_tls_pair(
        path,
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
    )?;
    match spec.auth.kind {
        SurrealAuthBranchKind::None => {
            if spec.auth.secret.is_some() || spec.auth.username_secret.is_some() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "a secret is set but auth.kind is \"none\"",
                ));
            }
        }
        SurrealAuthBranchKind::Basic => {
            if spec.auth.username.as_deref().is_none_or(str::is_empty)
                && spec.auth.username_secret.is_none()
            {
                return Err(invalid(
                    format!("{path}.auth.username"),
                    "auth.kind = \"basic\" needs username or username_secret",
                ));
            }
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind = \"basic\" needs password secret reference",
                ));
            }
        }
        SurrealAuthBranchKind::Bearer | SurrealAuthBranchKind::Jwt => {
            if spec.auth.secret.is_none() {
                return Err(invalid(
                    format!("{path}.auth.secret"),
                    "auth.kind needs token secret reference",
                ));
            }
        }
    }
    Ok(())
}
