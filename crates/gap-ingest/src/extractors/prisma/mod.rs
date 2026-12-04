//! Pure-Rust Prisma Schema Language (PSL) extractor (`WP-M9-04`, `GQLX-008`, `ADR-037`).
//!
//! Lexes and parses Prisma schema files (`datasource`, `generator`, `enum`, `model`, `view`,
//! `type`) without spawning external Node/Prisma binaries, enforces strict DoS/recursion/item
//! bounds (`ING-012`), and emits deterministic [`PrismaExtraction`] payloads containing:
//! - `SqlConfig`-compatible table, column, key, and operation definitions (`tenant_id` aware),
//! - `JoinEvidence::Fk` [`CandidateJoin`] proposals derived from `@relation(fields: [...], references: [...])`,
//! - A [`PrismaBranchProposal`] (`Protocol::Sql`, `TrustTier::T2`), and
//! - A canonical [`Cisg`] representation compatible with ingestion gates (`ING-010`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Instant;

use gap_core::ids::BranchId;
use gap_core::snapshot::{OpKind, Protocol, SideEffectLevel, TrustTier};

use crate::cisg::{
    ArgDef, CandidateJoin, Cisg, CisgValue, DocBlob, ExtractError, ExtractLimits, Extractor,
    ExtractorInfo, FieldDef, FieldRef, JoinCardinality, JoinEvidence, KeyDef, OperationDef,
    Pagination, SourceHandle, SourceRef, TypeDef, TypeRef, UntrustedText,
};
use crate::proposals::ProposeSourceInput;

use super::mcp::{
    allocate_unique_name, check_deadline, enforce_cisg_item_budget, named, non_null,
    sanitize_identifier, to_pascal_case,
};

const MAX_SQL_IDENTIFIER_LEN: usize = 63;
const DEFAULT_ROW_CAP: u32 = 1_000;
const DEFAULT_STATEMENT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_MAX_IN_FLIGHT: u32 = 8;
const DEFAULT_MAX_BATCH_SIZE: u32 = 1_000;
const DEFAULT_MAX_PAGE_SIZE: u32 = 1_000;
const DEFAULT_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Pure-Rust Prisma Schema Language extractor implementing [`Extractor`] (`GQLX-008`, `ADR-037`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PrismaSchemaExtractor;

impl Extractor for PrismaSchemaExtractor {
    fn kind(&self) -> Protocol {
        Protocol::Sql
    }

    fn extractor_info(&self) -> ExtractorInfo {
        ExtractorInfo {
            id: "prisma-psl".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    fn extract(&self, src: &SourceHandle, limits: &ExtractLimits) -> Result<Cisg, ExtractError> {
        let extracted = extract_prisma_schema(src, limits, &PrismaExtractOptions::default())?;
        Ok(extracted.cisg)
    }
}

/// Supported SQL dialects recognized by `gap-ngc-sql` `SqlConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrismaSqlDialect {
    /// SQLite 3.x dialect (`"sqlite"`).
    Sqlite,
    /// PostgreSQL 12+ dialect (`"postgres"`).
    Postgres,
}

impl PrismaSqlDialect {
    /// Canonical lowercase JSON string value expected by `gap-ngc-sql`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

/// Column SQL types matching `gap_ngc_sql::config::SqlType` (`"snake_case"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrismaSqlType {
    Text,
    Integer,
    Float,
    Boolean,
    Uuid,
    Timestamp,
    Json,
    Bytes,
}

impl PrismaSqlType {
    /// Canonical lowercase JSON string value expected by `gap-ngc-sql`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Integer => "integer",
            Self::Float => "float",
            Self::Boolean => "boolean",
            Self::Uuid => "uuid",
            Self::Timestamp => "timestamp",
            Self::Json => "json",
            Self::Bytes => "bytes",
        }
    }

    /// GraphQL scalar fallback matching `SqlType::graphql_scalar`.
    #[must_use]
    pub const fn default_graphql_scalar(self) -> &'static str {
        match self {
            Self::Text | Self::Timestamp | Self::Json | Self::Bytes => "String",
            Self::Integer => "Int",
            Self::Float => "Float",
            Self::Boolean => "Boolean",
            Self::Uuid => "ID",
        }
    }
}

/// Optional extraction configuration overrides (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrismaExtractOptions {
    /// Optional explicit GAP branch slug for [`PrismaBranchProposal`].
    pub branch_id: Option<BranchId>,
    /// Optional tenant identifier noted in CLI / branch proposal output.
    pub tenant_id: Option<String>,
    /// Optional explicit SQL dialect override when datasource provider differs or is omitted.
    pub dialect_override: Option<PrismaSqlDialect>,
}

/// Parsed `datasource` block metadata with credentials redacted (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaDatasource {
    /// Logical datasource block identifier in `.prisma` file.
    pub name: String,
    /// Raw Prisma `provider` string (e.g. `"postgresql"`, `"sqlite"`, `"mysql"`).
    pub provider: String,
    /// Normalized `gap-ngc-sql` dialect.
    pub dialect: PrismaSqlDialect,
    /// Redacted DSN or environment reference (never contains plaintext secrets).
    pub dsn_redacted: String,
    /// True if `url` referenced `env(...)`.
    pub uses_env_url: bool,
}

/// Parsed Prisma `enum` definition (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaEnumDef {
    /// Prisma enum identifier.
    pub name: String,
    /// Physical SQL enum name (`@@map` or `name`).
    pub db_name: String,
    /// Enum member identifiers in canonical source order.
    pub values: Vec<String>,
    /// Untrusted `///` doc comments wrapped for spotlighting.
    pub doc: UntrustedText,
}

/// Parsed physical column derived from a scalar/enum Prisma model field (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaColumnDef {
    /// Sanitized SQL column name (`@map(...)` if specified, otherwise Prisma field name).
    pub name: String,
    /// Original Prisma field name inside the `model` block.
    pub prisma_field: String,
    /// Original Prisma field base type (e.g. `"String"`, `"Int"`, `"Role"`).
    pub prisma_type: String,
    /// Normalized SQL column type for `SqlConfig`.
    pub sql_type: PrismaSqlType,
    /// Normalized CISG GraphQL type name.
    pub graphql_type: String,
    /// Whether the Prisma field declared list modifier `[]`.
    pub is_list: bool,
    /// Whether the database column accepts NULL.
    pub nullable: bool,
    /// True if part of the model primary key (`@id` / `@@id`).
    pub is_pk: bool,
    /// True if single-column `@unique` (or single-column `@@unique`).
    pub is_unique: bool,
    /// True if column represents multi-tenant partition key (`tenant_id` / `tenantId`).
    pub is_tenant_key: bool,
    /// Canonical string rendering of `@default(...)`, if any.
    pub default_expr: Option<String>,
    /// Native `@db.*` annotation if declared.
    pub native_type: Option<String>,
    /// Field documentation wrapped as [`UntrustedText`].
    pub doc: UntrustedText,
}

/// Validated `@relation(fields: [...], references: [...])` edge (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaRelationDef {
    /// Referencing Prisma model name.
    pub from_model: String,
    /// Referencing physical SQL table name.
    pub from_table: String,
    /// Prisma relation field name on `from_model`.
    pub from_field: String,
    /// Target Prisma model name.
    pub to_model: String,
    /// Target physical SQL table name.
    pub to_table: String,
    /// Optional explicit relation name from `@relation("Name")` or `name: "..."`.
    pub relation_name: Option<String>,
    /// Local physical SQL FK column names in declared order.
    pub fk_columns: Vec<String>,
    /// Referenced physical SQL column names on `to_table` in declared order.
    pub ref_columns: Vec<String>,
    /// Optional `onDelete` referential action.
    pub on_delete: Option<String>,
    /// Optional `onUpdate` referential action.
    pub on_update: Option<String>,
    /// Whether the FK column set uniquely identifies at most one child row (`OneToOne`).
    pub is_unique_fk: bool,
}

/// Extracted SQL table metadata for one Prisma `model` / `view` (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaTableDef {
    /// Original Prisma model name.
    pub model_name: String,
    /// Validated/sanitized physical SQL table name (`@@map` aware).
    pub table_name: String,
    /// PascalCase GAP GraphQL object type name.
    pub gap_name: String,
    /// Ordered SQL columns mapped from scalar/enum fields.
    pub columns: Vec<PrismaColumnDef>,
    /// Primary key column names (`@id` / `@@id` or deterministic fallback).
    pub primary_key: Vec<String>,
    /// Declared unique constraints (`@unique` / `@@unique`).
    pub unique_keys: Vec<Vec<String>>,
    /// Declared SQL indexes (`@@index`).
    pub indexes: Vec<Vec<String>>,
    /// True if model includes a `tenant_id` / `tenantId` column (`tenant_id` awareness).
    pub has_tenant_id: bool,
    /// Physical SQL column name of the tenant key, if present.
    pub tenant_column: Option<String>,
    /// Outgoing `@relation(fields: [...], references: [...])` foreign keys.
    pub relations: Vec<PrismaRelationDef>,
    /// Model documentation wrapped as [`UntrustedText`].
    pub doc: UntrustedText,
}

/// Per-column record inside [`PrismaSqlOperationConfig`], matching `gap_ngc_sql::config::ColumnDef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaSqlConfigColumn {
    /// SQL column identifier.
    pub name: String,
    /// `gap-ngc-sql` column SQL type.
    pub sql_type: PrismaSqlType,
    /// Whether column is nullable.
    pub nullable: bool,
}

/// Per-operation record inside [`PrismaSqlConfig`], matching `gap_ngc_sql::config::OperationConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaSqlOperationConfig {
    /// Operation identifier (`get_<table>_by_<pk>` or `list_<table>`).
    pub name: String,
    /// `"get_by_key"` or `"list"`.
    pub kind: &'static str,
    /// Physical SQL table name.
    pub table: String,
    /// Ordered table column definitions.
    pub columns: Vec<PrismaSqlConfigColumn>,
    /// Key columns for `get_by_key` lookup or deterministic `list` paging.
    pub key_columns: Vec<String>,
    /// Row cap per query.
    pub row_cap: u32,
    /// Statement timeout in milliseconds.
    pub statement_timeout_ms: u64,
    /// Simulated latency (always `0` for extracted configs).
    pub simulated_latency_ms: u64,
}

/// `gap-ngc-sql`-compatible connector configuration derived from Prisma PSL (`GQLX-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismaSqlConfig {
    /// Deterministic connector identifier (`prisma-<branch>`).
    pub connector_id: String,
    /// Pinned crate version.
    pub connector_version: String,
    /// SQL dialect (`"sqlite"` or `"postgres"`).
    pub dialect: PrismaSqlDialect,
    /// Redacted DSN or environment variable placeholder (`${DATABASE_URL}`).
    pub dsn: String,
    /// Max concurrent queries.
    pub max_in_flight: u32,
    /// Max batched `foreach` key count.
    pub max_batch_size: u32,
    /// Max rows per page.
    pub max_page_size: u32,
    /// Max serialized response bytes.
    pub max_response_bytes: u64,
    /// Names of tables exposing a `tenant_id` / `tenantId` partition column.
    pub tenant_aware_tables: Vec<String>,
    /// Deterministic `get_by_key` + `list` operations across all non-ignored tables.
    pub operations: Vec<PrismaSqlOperationConfig>,
}

impl PrismaSqlConfig {
    /// Encodes the connector config as canonical JSON matching `gap_ngc_sql::config::SqlConfig`.
    #[must_use]
    pub fn to_sql_config_cisg_value(&self) -> CisgValue {
        let mut root = BTreeMap::new();
        root.insert(
            "connector_id".to_owned(),
            CisgValue::String(self.connector_id.clone()),
        );
        root.insert(
            "connector_version".to_owned(),
            CisgValue::String(self.connector_version.clone()),
        );
        root.insert(
            "dialect".to_owned(),
            CisgValue::String(self.dialect.as_str().to_owned()),
        );
        root.insert("dsn".to_owned(), CisgValue::String(self.dsn.clone()));
        root.insert(
            "max_in_flight".to_owned(),
            CisgValue::Int(i64::from(self.max_in_flight)),
        );
        root.insert(
            "max_batch_size".to_owned(),
            CisgValue::Int(i64::from(self.max_batch_size)),
        );
        root.insert(
            "max_page_size".to_owned(),
            CisgValue::Int(i64::from(self.max_page_size)),
        );
        root.insert(
            "max_response_bytes".to_owned(),
            CisgValue::Int(i64::try_from(self.max_response_bytes).unwrap_or(i64::MAX)),
        );

        let ops = self
            .operations
            .iter()
            .map(|op| {
                let mut o = BTreeMap::new();
                o.insert("name".to_owned(), CisgValue::String(op.name.clone()));
                o.insert("kind".to_owned(), CisgValue::String(op.kind.to_owned()));
                o.insert("table".to_owned(), CisgValue::String(op.table.clone()));
                o.insert(
                    "columns".to_owned(),
                    CisgValue::Array(
                        op.columns
                            .iter()
                            .map(|col| {
                                let mut c = BTreeMap::new();
                                c.insert("name".to_owned(), CisgValue::String(col.name.clone()));
                                c.insert(
                                    "sql_type".to_owned(),
                                    CisgValue::String(col.sql_type.as_str().to_owned()),
                                );
                                c.insert("nullable".to_owned(), CisgValue::Bool(col.nullable));
                                CisgValue::Object(c)
                            })
                            .collect(),
                    ),
                );
                o.insert(
                    "key_columns".to_owned(),
                    CisgValue::Array(
                        op.key_columns
                            .iter()
                            .cloned()
                            .map(CisgValue::String)
                            .collect(),
                    ),
                );
                o.insert("row_cap".to_owned(), CisgValue::Int(i64::from(op.row_cap)));
                o.insert(
                    "statement_timeout_ms".to_owned(),
                    CisgValue::Int(i64::try_from(op.statement_timeout_ms).unwrap_or(i64::MAX)),
                );
                o.insert(
                    "simulated_latency_ms".to_owned(),
                    CisgValue::Int(i64::try_from(op.simulated_latency_ms).unwrap_or(i64::MAX)),
                );
                CisgValue::Object(o)
            })
            .collect();

        root.insert("operations".to_owned(), CisgValue::Array(ops));
        CisgValue::Object(root)
    }

    /// Serializes a `gap_ngc_sql::config::SqlConfig`-compatible JSON string.
    pub fn to_sql_config_json(&self) -> Result<String, ExtractError> {
        self.to_sql_config_cisg_value().to_canonical_json()
    }
}

/// Branch proposal emitted alongside SQL tables for GAP ingestion workflows (`GQLX-008`).
#[derive(Debug, Clone, PartialEq)]
pub struct PrismaBranchProposal {
    /// Deterministic branch slug.
    pub branch_id: BranchId,
    /// Optional tenant identifier associated with extraction.
    pub tenant_id: Option<String>,
    /// Ready-to-submit `T2` SQL source proposal.
    pub proposal: ProposeSourceInput,
    /// Selected SQL dialect.
    pub dialect: PrismaSqlDialect,
    /// Count of extracted SQL tables.
    pub table_count: usize,
    /// Count of generated `SqlConfig` operations.
    pub operation_count: usize,
    /// Count of FK `CandidateJoin` proposals derived from `@relation`.
    pub candidate_join_count: usize,
}

/// Complete deterministic output of extracting a Prisma PSL schema (`GQLX-008`, `ING-010`).
#[derive(Debug, Clone, PartialEq)]
pub struct PrismaExtraction {
    /// Lowercase hex SHA-256 of raw Prisma schema bytes.
    pub source_hash: String,
    /// Extracted `datasource` definitions with secrets redacted.
    pub datasources: Vec<PrismaDatasource>,
    /// Extracted Prisma `enum` definitions.
    pub enums: Vec<PrismaEnumDef>,
    /// Extracted SQL tables ordered deterministically by table name.
    pub tables: Vec<PrismaTableDef>,
    /// `gap-ngc-sql`-compatible connector configuration.
    pub sql_config: PrismaSqlConfig,
    /// Deterministic FK `CandidateJoin` proposals derived from `@relation`.
    pub candidate_joins: Vec<CandidateJoin>,
    /// GAP `ProposeSourceInput` branch proposal wrapper.
    pub branch_proposal: PrismaBranchProposal,
    /// Canonical [`Cisg`] model/enum/operation/join graph.
    pub cisg: Cisg,
}

impl PrismaExtraction {
    /// Encodes the structured summary (tables, enums, `sql_config`, joins, branch proposal) as [`CisgValue`].
    #[must_use]
    pub fn to_summary_cisg_value(&self) -> CisgValue {
        let mut root = BTreeMap::new();
        root.insert(
            "source_hash".to_owned(),
            CisgValue::String(self.source_hash.clone()),
        );

        let datasources = self
            .datasources
            .iter()
            .map(|ds| {
                let mut m = BTreeMap::new();
                m.insert("name".to_owned(), CisgValue::String(ds.name.clone()));
                m.insert(
                    "provider".to_owned(),
                    CisgValue::String(ds.provider.clone()),
                );
                m.insert(
                    "dialect".to_owned(),
                    CisgValue::String(ds.dialect.as_str().to_owned()),
                );
                m.insert(
                    "dsn_redacted".to_owned(),
                    CisgValue::String(ds.dsn_redacted.clone()),
                );
                m.insert("uses_env_url".to_owned(), CisgValue::Bool(ds.uses_env_url));
                CisgValue::Object(m)
            })
            .collect();
        root.insert("datasources".to_owned(), CisgValue::Array(datasources));

        let enums = self
            .enums
            .iter()
            .map(|en| {
                let mut m = BTreeMap::new();
                m.insert("name".to_owned(), CisgValue::String(en.name.clone()));
                m.insert("db_name".to_owned(), CisgValue::String(en.db_name.clone()));
                m.insert(
                    "values".to_owned(),
                    CisgValue::Array(en.values.iter().cloned().map(CisgValue::String).collect()),
                );
                CisgValue::Object(m)
            })
            .collect();
        root.insert("enums".to_owned(), CisgValue::Array(enums));

        let tables = self
            .tables
            .iter()
            .map(|tbl| {
                let mut m = BTreeMap::new();
                m.insert(
                    "model_name".to_owned(),
                    CisgValue::String(tbl.model_name.clone()),
                );
                m.insert(
                    "table_name".to_owned(),
                    CisgValue::String(tbl.table_name.clone()),
                );
                m.insert(
                    "gap_name".to_owned(),
                    CisgValue::String(tbl.gap_name.clone()),
                );
                m.insert(
                    "has_tenant_id".to_owned(),
                    CisgValue::Bool(tbl.has_tenant_id),
                );
                m.insert(
                    "tenant_column".to_owned(),
                    match &tbl.tenant_column {
                        Some(tc) => CisgValue::String(tc.clone()),
                        None => CisgValue::Null,
                    },
                );
                m.insert(
                    "primary_key".to_owned(),
                    CisgValue::Array(
                        tbl.primary_key
                            .iter()
                            .cloned()
                            .map(CisgValue::String)
                            .collect(),
                    ),
                );
                m.insert(
                    "unique_keys".to_owned(),
                    CisgValue::Array(
                        tbl.unique_keys
                            .iter()
                            .map(|uk| {
                                CisgValue::Array(
                                    uk.iter().cloned().map(CisgValue::String).collect(),
                                )
                            })
                            .collect(),
                    ),
                );
                m.insert(
                    "indexes".to_owned(),
                    CisgValue::Array(
                        tbl.indexes
                            .iter()
                            .map(|ix| {
                                CisgValue::Array(
                                    ix.iter().cloned().map(CisgValue::String).collect(),
                                )
                            })
                            .collect(),
                    ),
                );
                m.insert(
                    "columns".to_owned(),
                    CisgValue::Array(
                        tbl.columns
                            .iter()
                            .map(|col| {
                                let mut c = BTreeMap::new();
                                c.insert("name".to_owned(), CisgValue::String(col.name.clone()));
                                c.insert(
                                    "prisma_field".to_owned(),
                                    CisgValue::String(col.prisma_field.clone()),
                                );
                                c.insert(
                                    "prisma_type".to_owned(),
                                    CisgValue::String(col.prisma_type.clone()),
                                );
                                c.insert(
                                    "sql_type".to_owned(),
                                    CisgValue::String(col.sql_type.as_str().to_owned()),
                                );
                                c.insert(
                                    "graphql_type".to_owned(),
                                    CisgValue::String(col.graphql_type.clone()),
                                );
                                c.insert("is_list".to_owned(), CisgValue::Bool(col.is_list));
                                c.insert("nullable".to_owned(), CisgValue::Bool(col.nullable));
                                c.insert("is_pk".to_owned(), CisgValue::Bool(col.is_pk));
                                c.insert("is_unique".to_owned(), CisgValue::Bool(col.is_unique));
                                c.insert(
                                    "is_tenant_key".to_owned(),
                                    CisgValue::Bool(col.is_tenant_key),
                                );
                                c.insert(
                                    "default_expr".to_owned(),
                                    match &col.default_expr {
                                        Some(d) => CisgValue::String(d.clone()),
                                        None => CisgValue::Null,
                                    },
                                );
                                c.insert(
                                    "native_type".to_owned(),
                                    match &col.native_type {
                                        Some(n) => CisgValue::String(n.clone()),
                                        None => CisgValue::Null,
                                    },
                                );
                                CisgValue::Object(c)
                            })
                            .collect(),
                    ),
                );
                CisgValue::Object(m)
            })
            .collect();
        root.insert("tables".to_owned(), CisgValue::Array(tables));

        root.insert(
            "tenant_aware_tables".to_owned(),
            CisgValue::Array(
                self.sql_config
                    .tenant_aware_tables
                    .iter()
                    .cloned()
                    .map(CisgValue::String)
                    .collect(),
            ),
        );

        let joins = self
            .candidate_joins
            .iter()
            .map(|j| {
                let mut m = BTreeMap::new();
                m.insert(
                    "from_type".to_owned(),
                    CisgValue::String(j.from.type_name.clone()),
                );
                m.insert(
                    "from_field".to_owned(),
                    CisgValue::String(j.from.field_path.clone()),
                );
                m.insert(
                    "to_type".to_owned(),
                    CisgValue::String(j.to.type_name.clone()),
                );
                m.insert(
                    "to_field".to_owned(),
                    CisgValue::String(j.to.field_path.clone()),
                );
                m.insert(
                    "cardinality".to_owned(),
                    CisgValue::String(format!("{:?}", j.cardinality)),
                );
                m.insert(
                    "evidence".to_owned(),
                    CisgValue::String(format!("{:?}", j.evidence)),
                );
                CisgValue::Object(m)
            })
            .collect();
        root.insert("candidate_joins".to_owned(), CisgValue::Array(joins));

        let mut proposal = BTreeMap::new();
        proposal.insert(
            "branch_id".to_owned(),
            CisgValue::String(self.branch_proposal.branch_id.as_str().to_owned()),
        );
        proposal.insert(
            "tenant_id".to_owned(),
            match &self.branch_proposal.tenant_id {
                Some(t) => CisgValue::String(t.clone()),
                None => CisgValue::Null,
            },
        );
        proposal.insert("kind".to_owned(), CisgValue::String("sql".to_owned()));
        proposal.insert(
            "location".to_owned(),
            CisgValue::String(self.branch_proposal.proposal.location.clone()),
        );
        proposal.insert(
            "trust".to_owned(),
            CisgValue::String(format!("{:?}", self.branch_proposal.proposal.trust)),
        );
        proposal.insert(
            "dialect".to_owned(),
            CisgValue::String(self.branch_proposal.dialect.as_str().to_owned()),
        );
        proposal.insert(
            "table_count".to_owned(),
            CisgValue::Int(i64::try_from(self.branch_proposal.table_count).unwrap_or(i64::MAX)),
        );
        proposal.insert(
            "operation_count".to_owned(),
            CisgValue::Int(i64::try_from(self.branch_proposal.operation_count).unwrap_or(i64::MAX)),
        );
        proposal.insert(
            "candidate_join_count".to_owned(),
            CisgValue::Int(
                i64::try_from(self.branch_proposal.candidate_join_count).unwrap_or(i64::MAX),
            ),
        );
        root.insert("branch_proposal".to_owned(), CisgValue::Object(proposal));

        root.insert(
            "sql_config".to_owned(),
            self.sql_config.to_sql_config_cisg_value(),
        );

        CisgValue::Object(root)
    }

    /// Serializes [`Self::to_summary_cisg_value`] to canonical JSON.
    pub fn to_canonical_json(&self) -> Result<String, ExtractError> {
        self.to_summary_cisg_value().to_canonical_json()
    }
}

/// Extracts a Prisma schema from a raw string (`GQLX-008`, `ING-010`, `ING-012`).
pub fn extract_prisma_from_str(
    source_uri: &str,
    schema_psl: &str,
    limits: &ExtractLimits,
    options: &PrismaExtractOptions,
) -> Result<PrismaExtraction, ExtractError> {
    let src = SourceHandle::new(
        Protocol::Sql,
        source_uri,
        schema_psl.as_bytes().to_vec(),
        limits,
    )?;
    extract_prisma_schema(&src, limits, options)
}

/// Extracts a Prisma schema from a validated [`SourceHandle`] (`GQLX-008`, `ING-010`, `ING-012`).
pub fn extract_prisma_schema(
    src: &SourceHandle,
    limits: &ExtractLimits,
    options: &PrismaExtractOptions,
) -> Result<PrismaExtraction, ExtractError> {
    let started = Instant::now();
    check_deadline(started, limits)?;
    if src.as_bytes().len() > limits.max_bytes {
        return Err(ExtractError::TooLarge {
            bytes: src.as_bytes().len(),
            limit: limits.max_bytes,
        });
    }
    let text = std::str::from_utf8(src.as_bytes()).map_err(|_| ExtractError::Malformed {
        reason: "Prisma schema source is not valid UTF-8".to_owned(),
    })?;
    if text.trim().is_empty() {
        return Err(ExtractError::Malformed {
            reason: "empty Prisma schema".to_owned(),
        });
    }

    let tokens = tokenize_psl(text, limits, started)?;
    let parsed = PslParser::new(&tokens, limits, started).parse_schema()?;
    build_prisma_extraction(src, parsed, limits, options, started)
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum PslTokKind {
    Ident(String),
    StringLit(String),
    Number(String),
    DocComment(String),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Eq,
    Comma,
    Colon,
    Dot,
    At,
    AtAt,
    Question,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PslTok {
    kind: PslTokKind,
    line: usize,
    new_line_before: bool,
}

fn tokenize_psl(
    text: &str,
    limits: &ExtractLimits,
    started: Instant,
) -> Result<Vec<PslTok>, ExtractError> {
    let mut tokens = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut saw_newline = true;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    // Allow tokens to scale reasonably with `max_items` while rejecting pathological floods.
    let token_budget = limits.max_items.saturating_mul(24).max(128);

    while i < bytes.len() {
        if tokens.len() % 512 == 0 {
            check_deadline(started, limits)?;
        }
        let b = bytes[i];

        // Skip whitespace and track line numbers cleanly.
        if b == b'\n' {
            i += 1;
            line += 1;
            saw_newline = true;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comments: `/// doc` vs `// comment`
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            let is_doc = i + 2 < bytes.len() && bytes[i + 2] == b'/';
            i += if is_doc { 3 } else { 2 };
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if is_doc {
                let content = text[start..i].trim().to_owned();
                push_psl_tok(
                    &mut tokens,
                    PslTok {
                        kind: PslTokKind::DocComment(content),
                        line,
                        new_line_before: saw_newline,
                    },
                    token_budget,
                )?;
                saw_newline = false;
            }
            continue;
        }

        // Block comments `/* ... */`
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(ExtractError::Malformed {
                    reason: format!("unterminated '/*' block comment starting near line {line}"),
                });
            }
            continue;
        }

        // Double-quoted string literal
        if b == b'"' {
            let start_line = line;
            i += 1;
            let mut out = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let rest = &text[i..];
                let Some(ch) = rest.chars().next() else {
                    break;
                };
                if ch == '\n' {
                    return Err(ExtractError::Malformed {
                        reason: format!("unterminated string literal at line {start_line}"),
                    });
                }
                i += ch.len_utf8();
                if ch == '"' {
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    let Some(esc) = text[i..].chars().next() else {
                        return Err(ExtractError::Malformed {
                            reason: format!(
                                "unterminated escape in string literal at line {start_line}"
                            ),
                        });
                    };
                    i += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                } else {
                    out.push(ch);
                }
            }
            if !closed {
                return Err(ExtractError::Malformed {
                    reason: format!("unterminated string literal at line {start_line}"),
                });
            }
            push_psl_tok(
                &mut tokens,
                PslTok {
                    kind: PslTokKind::StringLit(out),
                    line: start_line,
                    new_line_before: saw_newline,
                },
                token_budget,
            )?;
            saw_newline = false;
            continue;
        }

        // Single/double character punctuation
        let kind = match b {
            b'{' => {
                brace_depth += 1;
                check_psl_depth(brace_depth + paren_depth + bracket_depth, limits)?;
                i += 1;
                PslTokKind::LBrace
            }
            b'}' => {
                brace_depth =
                    brace_depth
                        .checked_sub(1)
                        .ok_or_else(|| ExtractError::Malformed {
                            reason: format!("unexpected '}}' at line {line}"),
                        })?;
                i += 1;
                PslTokKind::RBrace
            }
            b'(' => {
                paren_depth += 1;
                check_psl_depth(brace_depth + paren_depth + bracket_depth, limits)?;
                i += 1;
                PslTokKind::LParen
            }
            b')' => {
                paren_depth =
                    paren_depth
                        .checked_sub(1)
                        .ok_or_else(|| ExtractError::Malformed {
                            reason: format!("unexpected ')' at line {line}"),
                        })?;
                i += 1;
                PslTokKind::RParen
            }
            b'[' => {
                bracket_depth += 1;
                check_psl_depth(brace_depth + paren_depth + bracket_depth, limits)?;
                i += 1;
                PslTokKind::LBracket
            }
            b']' => {
                bracket_depth =
                    bracket_depth
                        .checked_sub(1)
                        .ok_or_else(|| ExtractError::Malformed {
                            reason: format!("unexpected ']' at line {line}"),
                        })?;
                i += 1;
                PslTokKind::RBracket
            }
            b'=' => {
                i += 1;
                PslTokKind::Eq
            }
            b',' => {
                i += 1;
                PslTokKind::Comma
            }
            b':' => {
                i += 1;
                PslTokKind::Colon
            }
            b'.' => {
                i += 1;
                PslTokKind::Dot
            }
            b'?' => {
                i += 1;
                PslTokKind::Question
            }
            b'@' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'@' {
                    i += 2;
                    PslTokKind::AtAt
                } else {
                    i += 1;
                    PslTokKind::At
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if b == b'-' {
                    if i + 1 >= bytes.len() || !bytes[i + 1].is_ascii_digit() {
                        return Err(ExtractError::Malformed {
                            reason: format!("unexpected '-' at line {line}"),
                        });
                    }
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                PslTokKind::Number(text[start..i].to_owned())
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                PslTokKind::Ident(text[start..i].to_owned())
            }
            other => {
                let ch = text[i..].chars().next().unwrap_or(char::from(other));
                return Err(ExtractError::Malformed {
                    reason: format!("unexpected character '{ch}' in Prisma schema at line {line}"),
                });
            }
        };

        push_psl_tok(
            &mut tokens,
            PslTok {
                kind,
                line,
                new_line_before: saw_newline,
            },
            token_budget,
        )?;
        saw_newline = false;
    }

    if brace_depth != 0 || paren_depth != 0 || bracket_depth != 0 {
        return Err(ExtractError::Malformed {
            reason: "unterminated '{', '(', or '[' delimiter in Prisma schema".to_owned(),
        });
    }

    Ok(tokens)
}

fn push_psl_tok(tokens: &mut Vec<PslTok>, tok: PslTok, budget: usize) -> Result<(), ExtractError> {
    if tokens.len() >= budget {
        return Err(ExtractError::TooManyItems {
            items: tokens.len() + 1,
            limit: budget,
        });
    }
    tokens.push(tok);
    Ok(())
}

fn check_psl_depth(depth: usize, limits: &ExtractLimits) -> Result<(), ExtractError> {
    if depth > limits.max_depth {
        return Err(ExtractError::DepthExceeded {
            depth,
            limit: limits.max_depth,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AST & Recursive-Descent Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum PslExpr {
    String(String),
    Number(String),
    Bool(bool),
    Ident(String),
    Call { name: String, args: Vec<PslArg> },
    Array(Vec<PslExpr>),
}

impl PslExpr {
    fn render(&self) -> String {
        match self {
            Self::String(s) => format!("\"{s}\""),
            Self::Number(n) | Self::Ident(n) => n.clone(),
            Self::Bool(b) => b.to_string(),
            Self::Call { name, args } => {
                let rendered_args: Vec<String> = args
                    .iter()
                    .map(|a| match &a.name {
                        Some(k) => format!("{k}: {}", a.value.render()),
                        None => a.value.render(),
                    })
                    .collect();
                format!("{name}({})", rendered_args.join(", "))
            }
            Self::Array(items) => {
                let inner: Vec<String> = items.iter().map(Self::render).collect();
                format!("[{}]", inner.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PslArg {
    name: Option<String>,
    value: PslExpr,
}

#[derive(Debug, Clone)]
struct PslAttr {
    name: String,
    args: Vec<PslArg>,
    line: usize,
}

#[derive(Debug, Clone)]
struct PslField {
    name: String,
    base_type: String,
    is_optional: bool,
    is_list: bool,
    attrs: Vec<PslAttr>,
    doc: String,
    line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelBlockKind {
    Model,
    View,
    CompositeType,
}

#[derive(Debug, Clone)]
struct PslModel {
    name: String,
    kind: ModelBlockKind,
    fields: Vec<PslField>,
    block_attrs: Vec<PslAttr>,
    doc: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct PslEnumMember {
    name: String,
    attrs: Vec<PslAttr>,
}

#[derive(Debug, Clone)]
struct PslEnum {
    name: String,
    members: Vec<PslEnumMember>,
    block_attrs: Vec<PslAttr>,
    doc: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct PslKeyValueBlock {
    name: String,
    props: BTreeMap<String, PslExpr>,
}

#[derive(Debug, Default)]
struct ParsedPsl {
    datasources: Vec<PslKeyValueBlock>,
    generators: Vec<PslKeyValueBlock>,
    enums: Vec<PslEnum>,
    models: Vec<PslModel>,
}

struct PslParser<'a> {
    tokens: &'a [PslTok],
    pos: usize,
    limits: &'a ExtractLimits,
    started: Instant,
    item_count: usize,
}

impl<'a> PslParser<'a> {
    fn new(tokens: &'a [PslTok], limits: &'a ExtractLimits, started: Instant) -> Self {
        Self {
            tokens,
            pos: 0,
            limits,
            started,
            item_count: 0,
        }
    }

    fn bump_items(&mut self) -> Result<(), ExtractError> {
        self.item_count += 1;
        if self.item_count > self.limits.max_items {
            return Err(ExtractError::TooManyItems {
                items: self.item_count,
                limit: self.limits.max_items,
            });
        }
        Ok(())
    }

    fn peek(&self) -> Option<&'a PslTok> {
        self.tokens.get(self.pos)
    }

    fn peek_n(&self, offset: usize) -> Option<&'a PslTok> {
        self.tokens.get(self.pos + offset)
    }

    fn next(&mut self) -> Result<&'a PslTok, ExtractError> {
        let tok = self
            .tokens
            .get(self.pos)
            .ok_or_else(|| ExtractError::Malformed {
                reason: "unexpected end of Prisma schema".to_owned(),
            })?;
        self.pos += 1;
        Ok(tok)
    }

    fn take_doc_comments(&mut self) -> String {
        let mut docs = Vec::new();
        while let Some(tok) = self.peek() {
            if let PslTokKind::DocComment(text) = &tok.kind {
                docs.push(text.clone());
                self.pos += 1;
            } else {
                break;
            }
        }
        docs.join("\n")
    }

    fn expect_ident(&mut self, ctx: &str) -> Result<String, ExtractError> {
        let tok = self.next()?;
        match &tok.kind {
            PslTokKind::Ident(s) => Ok(s.clone()),
            other => Err(ExtractError::Malformed {
                reason: format!(
                    "expected identifier for {ctx} at line {}, got {other:?}",
                    tok.line
                ),
            }),
        }
    }

    fn expect_kind(&mut self, expected: &PslTokKind, label: &str) -> Result<(), ExtractError> {
        let tok = self.next()?;
        if &tok.kind == expected {
            Ok(())
        } else {
            Err(ExtractError::Malformed {
                reason: format!("expected '{label}' at line {}", tok.line),
            })
        }
    }

    fn parse_schema(&mut self) -> Result<ParsedPsl, ExtractError> {
        let mut parsed = ParsedPsl::default();
        let mut seen_block_names = BTreeSet::new();

        loop {
            check_deadline(self.started, self.limits)?;
            let doc = self.take_doc_comments();
            let Some(tok) = self.peek() else {
                if !doc.is_empty()
                    && parsed.datasources.is_empty()
                    && parsed.generators.is_empty()
                    && parsed.enums.is_empty()
                    && parsed.models.is_empty()
                {
                    return Err(ExtractError::Malformed {
                        reason: "Prisma schema contains only comments and no declarations"
                            .to_owned(),
                    });
                }
                break;
            };
            let line = tok.line;
            let keyword = self.expect_ident("top-level keyword")?;
            let block_name = self.expect_ident("block name")?;
            self.expect_kind(&PslTokKind::LBrace, "{")?;
            self.bump_items()?;

            match keyword.as_str() {
                "datasource" => {
                    let props = self.parse_kv_block()?;
                    parsed.datasources.push(PslKeyValueBlock {
                        name: block_name,
                        props,
                    });
                }
                "generator" => {
                    let props = self.parse_kv_block()?;
                    parsed.generators.push(PslKeyValueBlock {
                        name: block_name,
                        props,
                    });
                }
                "enum" => {
                    if !seen_block_names.insert(block_name.clone()) {
                        return Err(ExtractError::Malformed {
                            reason: format!(
                                "duplicate Prisma type/enum name '{block_name}' at line {line}"
                            ),
                        });
                    }
                    let (members, block_attrs) = self.parse_enum_block(&block_name, line)?;
                    parsed.enums.push(PslEnum {
                        name: block_name,
                        members,
                        block_attrs,
                        doc,
                        line,
                    });
                }
                "model" | "view" | "type" => {
                    if !seen_block_names.insert(block_name.clone()) {
                        return Err(ExtractError::Malformed {
                            reason: format!(
                                "duplicate Prisma type/model name '{block_name}' at line {line}"
                            ),
                        });
                    }
                    let kind = match keyword.as_str() {
                        "view" => ModelBlockKind::View,
                        "type" => ModelBlockKind::CompositeType,
                        _ => ModelBlockKind::Model,
                    };
                    let (fields, block_attrs) = self.parse_model_block(&block_name, line)?;
                    parsed.models.push(PslModel {
                        name: block_name,
                        kind,
                        fields,
                        block_attrs,
                        doc,
                        line,
                    });
                }
                other => {
                    return Err(ExtractError::Malformed {
                        reason: format!("unsupported top-level PSL block '{other}' at line {line}"),
                    });
                }
            }
        }

        Ok(parsed)
    }

    fn parse_kv_block(&mut self) -> Result<BTreeMap<String, PslExpr>, ExtractError> {
        let mut props = BTreeMap::new();
        loop {
            check_deadline(self.started, self.limits)?;
            let _ = self.take_doc_comments();
            let Some(tok) = self.peek() else {
                return Err(ExtractError::Malformed {
                    reason: "unterminated datasource/generator block".to_owned(),
                });
            };
            if tok.kind == PslTokKind::RBrace {
                self.pos += 1;
                break;
            }
            let key = self.expect_ident("block property name")?;
            self.expect_kind(&PslTokKind::Eq, "=")?;
            let val = self.parse_expr(0)?;
            props.insert(key, val);
        }
        Ok(props)
    }

    fn parse_enum_block(
        &mut self,
        enum_name: &str,
        start_line: usize,
    ) -> Result<(Vec<PslEnumMember>, Vec<PslAttr>), ExtractError> {
        let mut members = Vec::new();
        let mut seen_members = BTreeSet::new();
        let mut block_attrs = Vec::new();

        loop {
            check_deadline(self.started, self.limits)?;
            let _ = self.take_doc_comments();
            let Some(tok) = self.peek() else {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "unterminated enum '{enum_name}' starting at line {start_line}"
                    ),
                });
            };
            match &tok.kind {
                PslTokKind::RBrace => {
                    self.pos += 1;
                    break;
                }
                PslTokKind::AtAt => {
                    let attr = self.parse_attr(true)?;
                    block_attrs.push(attr);
                }
                PslTokKind::Ident(_) => {
                    let member_line = tok.line;
                    let name = self.expect_ident("enum member")?;
                    if !seen_members.insert(name.clone()) {
                        return Err(ExtractError::Malformed {
                            reason: format!(
                                "duplicate member '{name}' in enum '{enum_name}' at line {member_line}"
                            ),
                        });
                    }
                    self.bump_items()?;
                    let mut attrs = Vec::new();
                    while let Some(next_tok) = self.peek() {
                        if !next_tok.new_line_before && next_tok.kind == PslTokKind::At {
                            attrs.push(self.parse_attr(false)?);
                        } else {
                            break;
                        }
                    }
                    members.push(PslEnumMember { name, attrs });
                }
                other => {
                    return Err(ExtractError::Malformed {
                        reason: format!(
                            "unexpected token {other:?} inside enum '{enum_name}' at line {}",
                            tok.line
                        ),
                    });
                }
            }
        }

        if members.is_empty() {
            return Err(ExtractError::Malformed {
                reason: format!("Prisma enum '{enum_name}' at line {start_line} has no values"),
            });
        }

        Ok((members, block_attrs))
    }

    fn parse_model_block(
        &mut self,
        model_name: &str,
        start_line: usize,
    ) -> Result<(Vec<PslField>, Vec<PslAttr>), ExtractError> {
        let mut fields = Vec::new();
        let mut seen_fields = BTreeSet::new();
        let mut block_attrs = Vec::new();

        loop {
            check_deadline(self.started, self.limits)?;
            let doc = self.take_doc_comments();
            let Some(tok) = self.peek() else {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "unterminated model '{model_name}' starting at line {start_line}"
                    ),
                });
            };
            match &tok.kind {
                PslTokKind::RBrace => {
                    self.pos += 1;
                    break;
                }
                PslTokKind::AtAt => {
                    let attr = self.parse_attr(true)?;
                    block_attrs.push(attr);
                }
                PslTokKind::Ident(_) => {
                    let field_line = tok.line;
                    let field_name = self.expect_ident("model field name")?;
                    if !seen_fields.insert(field_name.clone()) {
                        return Err(ExtractError::Malformed {
                            reason: format!(
                                "duplicate field '{field_name}' on model '{model_name}' at line {field_line}"
                            ),
                        });
                    }
                    self.bump_items()?;
                    // Field type must stay on the same declaration line in PSL.
                    let base_type = match self.peek() {
                        Some(t) if !t.new_line_before => self.expect_ident("field type")?,
                        _ => {
                            return Err(ExtractError::Malformed {
                                reason: format!(
                                    "missing type for field '{model_name}.{field_name}' at line {field_line}"
                                ),
                            });
                        }
                    };
                    let (is_optional, is_list) = self.parse_type_modifiers(field_line)?;
                    let mut attrs = Vec::new();
                    while let Some(next_tok) = self.peek() {
                        if !next_tok.new_line_before && next_tok.kind == PslTokKind::At {
                            attrs.push(self.parse_attr(false)?);
                        } else {
                            break;
                        }
                    }
                    fields.push(PslField {
                        name: field_name,
                        base_type,
                        is_optional,
                        is_list,
                        attrs,
                        doc,
                        line: field_line,
                    });
                }
                other => {
                    return Err(ExtractError::Malformed {
                        reason: format!(
                            "unexpected token {other:?} in model '{model_name}' at line {}",
                            tok.line
                        ),
                    });
                }
            }
        }

        if fields.is_empty() {
            return Err(ExtractError::Malformed {
                reason: format!("Prisma model '{model_name}' at line {start_line} has no fields"),
            });
        }

        Ok((fields, block_attrs))
    }

    fn parse_type_modifiers(&mut self, field_line: usize) -> Result<(bool, bool), ExtractError> {
        let mut is_optional = false;
        let mut is_list = false;

        while let Some(tok) = self.peek() {
            if tok.new_line_before {
                break;
            }
            match tok.kind {
                PslTokKind::Question => {
                    if is_optional || is_list {
                        return Err(ExtractError::Malformed {
                            reason: format!("invalid type modifier '?' at line {field_line}"),
                        });
                    }
                    self.pos += 1;
                    is_optional = true;
                }
                PslTokKind::LBracket => {
                    if is_optional || is_list {
                        return Err(ExtractError::Malformed {
                            reason: format!("invalid list modifier '[]' at line {field_line}"),
                        });
                    }
                    self.pos += 1;
                    self.expect_kind(&PslTokKind::RBracket, "]")?;
                    is_list = true;
                }
                _ => break,
            }
        }
        Ok((is_optional, is_list))
    }

    fn parse_attr(&mut self, is_block: bool) -> Result<PslAttr, ExtractError> {
        let tok = self.next()?;
        let line = tok.line;
        let expected = if is_block {
            PslTokKind::AtAt
        } else {
            PslTokKind::At
        };
        if tok.kind != expected {
            return Err(ExtractError::Malformed {
                reason: format!("expected attribute prefix at line {line}"),
            });
        }

        let mut name = self.expect_ident("attribute name")?;
        while let Some(next_tok) = self.peek() {
            if !next_tok.new_line_before && next_tok.kind == PslTokKind::Dot {
                self.pos += 1;
                let seg = self.expect_ident("dotted attribute segment")?;
                name.push('.');
                name.push_str(&seg);
            } else {
                break;
            }
        }

        let args = if let Some(next_tok) = self.peek()
            && !next_tok.new_line_before
            && next_tok.kind == PslTokKind::LParen
        {
            self.pos += 1;
            self.parse_arg_list(1)?
        } else {
            Vec::new()
        };

        Ok(PslAttr { name, args, line })
    }

    fn parse_arg_list(&mut self, depth: usize) -> Result<Vec<PslArg>, ExtractError> {
        check_psl_depth(depth, self.limits)?;
        let mut args = Vec::new();
        loop {
            check_deadline(self.started, self.limits)?;
            let Some(tok) = self.peek() else {
                return Err(ExtractError::Malformed {
                    reason: "unterminated '(' argument list in Prisma schema".to_owned(),
                });
            };
            if tok.kind == PslTokKind::RParen {
                self.pos += 1;
                break;
            }
            let arg = if let Some(PslTok {
                kind: PslTokKind::Ident(arg_name),
                ..
            }) = self.peek()
                && self.peek_n(1).is_some_and(|t| t.kind == PslTokKind::Colon)
            {
                let key = arg_name.clone();
                self.pos += 2;
                let val = self.parse_expr(depth + 1)?;
                PslArg {
                    name: Some(key),
                    value: val,
                }
            } else {
                let val = self.parse_expr(depth + 1)?;
                PslArg {
                    name: None,
                    value: val,
                }
            };
            args.push(arg);

            match self.peek() {
                Some(t) if t.kind == PslTokKind::Comma => {
                    self.pos += 1;
                }
                Some(t) if t.kind == PslTokKind::RParen => {}
                Some(t) => {
                    return Err(ExtractError::Malformed {
                        reason: format!(
                            "expected ',' or ')' after attribute argument at line {}",
                            t.line
                        ),
                    });
                }
                None => {
                    return Err(ExtractError::Malformed {
                        reason: "unterminated '(' argument list in Prisma schema".to_owned(),
                    });
                }
            }
        }
        Ok(args)
    }

    fn parse_expr(&mut self, depth: usize) -> Result<PslExpr, ExtractError> {
        check_psl_depth(depth, self.limits)?;
        let tok = self.next()?;
        let line = tok.line;
        match &tok.kind {
            PslTokKind::StringLit(s) => Ok(PslExpr::String(s.clone())),
            PslTokKind::Number(n) => Ok(PslExpr::Number(n.clone())),
            PslTokKind::LBracket => {
                let mut items = Vec::new();
                loop {
                    let Some(next) = self.peek() else {
                        return Err(ExtractError::Malformed {
                            reason: format!("unterminated '[' array starting at line {line}"),
                        });
                    };
                    if next.kind == PslTokKind::RBracket {
                        self.pos += 1;
                        break;
                    }
                    items.push(self.parse_expr(depth + 1)?);
                    match self.peek() {
                        Some(t) if t.kind == PslTokKind::Comma => {
                            self.pos += 1;
                        }
                        Some(t) if t.kind == PslTokKind::RBracket => {}
                        Some(t) => {
                            return Err(ExtractError::Malformed {
                                reason: format!("expected ',' or ']' in array at line {}", t.line),
                            });
                        }
                        None => {
                            return Err(ExtractError::Malformed {
                                reason: format!("unterminated '[' array starting at line {line}"),
                            });
                        }
                    }
                }
                Ok(PslExpr::Array(items))
            }
            PslTokKind::Ident(ident) => {
                let mut full = ident.clone();
                while let Some(next_tok) = self.peek() {
                    if !next_tok.new_line_before && next_tok.kind == PslTokKind::Dot {
                        self.pos += 1;
                        let seg = self.expect_ident("dotted identifier segment")?;
                        full.push('.');
                        full.push_str(&seg);
                    } else {
                        break;
                    }
                }
                if let Some(next_tok) = self.peek()
                    && !next_tok.new_line_before
                    && next_tok.kind == PslTokKind::LParen
                {
                    self.pos += 1;
                    let args = self.parse_arg_list(depth + 1)?;
                    return Ok(PslExpr::Call { name: full, args });
                }
                match full.as_str() {
                    "true" => Ok(PslExpr::Bool(true)),
                    "false" => Ok(PslExpr::Bool(false)),
                    _ => Ok(PslExpr::Ident(full)),
                }
            }
            other => Err(ExtractError::Malformed {
                reason: format!(
                    "unexpected expression token {other:?} in Prisma schema at line {line}"
                ),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Semantic Extraction, SqlConfig Mapping & CISG Assembly
// ---------------------------------------------------------------------------

fn build_prisma_extraction(
    src: &SourceHandle,
    parsed: ParsedPsl,
    limits: &ExtractLimits,
    options: &PrismaExtractOptions,
    started: Instant,
) -> Result<PrismaExtraction, ExtractError> {
    let datasources = parse_datasources(&parsed.datasources)?;
    let dialect = options
        .dialect_override
        .or_else(|| datasources.first().map(|d| d.dialect))
        .unwrap_or(PrismaSqlDialect::Postgres);

    let dsn = datasources
        .first()
        .map(|d| d.dsn_redacted.clone())
        .unwrap_or_else(|| match dialect {
            PrismaSqlDialect::Sqlite => ":memory:".to_owned(),
            PrismaSqlDialect::Postgres => "${DATABASE_URL}".to_owned(),
        });

    let mut enum_map: BTreeMap<String, PrismaEnumDef> = BTreeMap::new();
    let mut enums = Vec::new();
    for en in &parsed.enums {
        if en.block_attrs.iter().any(|a| a.name == "ignore") {
            continue;
        }
        let db_name =
            extract_map_attr(&en.block_attrs, en.line)?.unwrap_or_else(|| en.name.clone());
        let values = en
            .members
            .iter()
            .filter(|m| !m.attrs.iter().any(|a| a.name == "ignore"))
            .map(|m| m.name.clone())
            .collect::<Vec<_>>();
        let def = PrismaEnumDef {
            name: en.name.clone(),
            db_name,
            values,
            doc: UntrustedText::from_raw(en.doc.clone()),
        };
        enum_map.insert(en.name.clone(), def.clone());
        enums.push(def);
    }

    let composite_names: BTreeSet<String> = parsed
        .models
        .iter()
        .filter(|m| m.kind == ModelBlockKind::CompositeType)
        .map(|m| m.name.clone())
        .collect();

    let model_names: BTreeSet<String> = parsed
        .models
        .iter()
        .filter(|m| m.kind != ModelBlockKind::CompositeType)
        .map(|m| m.name.clone())
        .collect();

    // First pass: resolve physical table names and column definitions per non-ignored SQL model.
    struct ModelIntermediate<'a> {
        raw: &'a PslModel,
        table_name: String,
        gap_name: String,
        columns: Vec<PrismaColumnDef>,
        field_to_col: BTreeMap<String, String>,
        primary_key: Vec<String>,
        unique_keys: Vec<Vec<String>>,
        indexes: Vec<Vec<String>>,
    }

    let mut used_table_names = BTreeSet::new();
    let mut intermediates: BTreeMap<String, ModelIntermediate<'_>> = BTreeMap::new();

    for m in &parsed.models {
        check_deadline(started, limits)?;
        if m.kind == ModelBlockKind::CompositeType
            || m.block_attrs.iter().any(|a| a.name == "ignore")
        {
            continue;
        }

        let raw_table = extract_map_attr(&m.block_attrs, m.line)?.unwrap_or_else(|| m.name.clone());
        let table_base = sanitize_sql_ident(&raw_table, "table");
        let table_name = allocate_unique_sql_name(&table_base, &mut used_table_names);
        let gap_name = to_pascal_case(&m.name);

        let mut used_cols = BTreeSet::new();
        let mut columns = Vec::new();
        let mut field_to_col = BTreeMap::new();
        let mut inline_pk = Vec::new();
        let mut unique_keys = Vec::new();

        for f in &m.fields {
            if f.attrs.iter().any(|a| a.name == "ignore") {
                continue;
            }
            if model_names.contains(&f.base_type) {
                // Navigation/relation field: no physical SQL column (handled in relation pass).
                continue;
            }

            let raw_col = extract_map_attr(&f.attrs, f.line)?.unwrap_or_else(|| f.name.clone());
            let col_base = sanitize_sql_ident(&raw_col, "col");
            let col_name = allocate_unique_sql_name(&col_base, &mut used_cols);

            let is_pk_attr = f.attrs.iter().any(|a| a.name == "id");
            let is_unique_attr = f.attrs.iter().any(|a| a.name == "unique");
            let native_type = f.attrs.iter().find(|a| a.name.starts_with("db.")).map(|a| {
                if a.args.is_empty() {
                    a.name.clone()
                } else {
                    let rendered: Vec<String> =
                        a.args.iter().map(|arg| arg.value.render()).collect();
                    format!("{}({})", a.name, rendered.join(", "))
                }
            });
            let default_expr = f.attrs.iter().find(|a| a.name == "default").map(|a| {
                let rendered: Vec<String> = a
                    .args
                    .iter()
                    .map(|arg| match &arg.name {
                        Some(k) => format!("{k}: {}", arg.value.render()),
                        None => arg.value.render(),
                    })
                    .collect();
                rendered.join(", ")
            });

            let (sql_type, graphql_type) = map_prisma_field_type(
                &f.base_type,
                f.is_list,
                native_type.as_deref(),
                default_expr.as_deref(),
                &enum_map,
                &composite_names,
            )?;

            let is_tenant_key = is_tenant_identifier(&f.name) || is_tenant_identifier(&col_name);
            let nullable = f.is_optional && !is_pk_attr;

            if is_pk_attr {
                inline_pk.push(col_name.clone());
            }
            if is_unique_attr {
                unique_keys.push(vec![col_name.clone()]);
            }

            field_to_col.insert(f.name.clone(), col_name.clone());
            columns.push(PrismaColumnDef {
                name: col_name,
                prisma_field: f.name.clone(),
                prisma_type: f.base_type.clone(),
                sql_type,
                graphql_type,
                is_list: f.is_list,
                nullable,
                is_pk: is_pk_attr,
                is_unique: is_unique_attr,
                is_tenant_key,
                default_expr,
                native_type,
                doc: UntrustedText::from_raw(f.doc.clone()),
            });
        }

        if columns.is_empty() {
            return Err(ExtractError::Malformed {
                reason: format!(
                    "Prisma model '{}' has no physical scalar/enum columns",
                    m.name
                ),
            });
        }

        let mut primary_key = Vec::new();
        for attr in &m.block_attrs {
            match attr.name.as_str() {
                "id" => {
                    if !inline_pk.is_empty() || !primary_key.is_empty() {
                        return Err(ExtractError::Malformed {
                            reason: format!(
                                "model '{}' specifies conflicting @id / @@id primary keys at line {}",
                                m.name, attr.line
                            ),
                        });
                    }
                    let cols = resolve_attr_field_list(attr, &field_to_col, &m.name)?;
                    primary_key = cols;
                }
                "unique" => {
                    let cols = resolve_attr_field_list(attr, &field_to_col, &m.name)?;
                    if !unique_keys.contains(&cols) {
                        unique_keys.push(cols);
                    }
                }
                "index" | "fulltext" => {
                    let _ = resolve_attr_field_list(attr, &field_to_col, &m.name)?;
                }
                _ => {}
            }
        }
        let indexes = extract_model_indexes(m, &field_to_col)?;

        if primary_key.is_empty() {
            primary_key = inline_pk;
        }
        if !primary_key.is_empty() {
            for col in &mut columns {
                if primary_key.contains(&col.name) {
                    col.is_pk = true;
                    col.nullable = false;
                }
            }
        }

        intermediates.insert(
            m.name.clone(),
            ModelIntermediate {
                raw: m,
                table_name,
                gap_name,
                columns,
                field_to_col,
                primary_key,
                unique_keys,
                indexes,
            },
        );
    }

    if intermediates.is_empty() {
        return Err(ExtractError::Malformed {
            reason: "Prisma schema defines no non-ignored SQL models".to_owned(),
        });
    }

    // Second pass: resolve and validate `@relation(fields: [...], references: [...])` edges.
    let mut relations_by_model: BTreeMap<String, Vec<PrismaRelationDef>> = BTreeMap::new();
    for (src_name, src_mid) in &intermediates {
        for f in &src_mid.raw.fields {
            if f.attrs.iter().any(|a| a.name == "ignore") {
                continue;
            }
            if !model_names.contains(&f.base_type) {
                continue;
            }
            let Some(rel_attr) = f.attrs.iter().find(|a| a.name == "relation") else {
                continue;
            };
            let parsed_rel = parse_relation_attr(rel_attr, src_name, &f.name)?;
            if parsed_rel.fields.is_empty() && parsed_rel.references.is_empty() {
                // Back-relation carrying only `@relation("Name")` or referential actions on implicit side.
                continue;
            }
            if parsed_rel.fields.is_empty() || parsed_rel.references.is_empty() {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "@relation on '{src_name}.{}' at line {} must specify both `fields` and `references`",
                        f.name, rel_attr.line
                    ),
                });
            }
            if parsed_rel.fields.len() != parsed_rel.references.len() {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "@relation on '{src_name}.{}' has {} `fields` vs {} `references`",
                        f.name,
                        parsed_rel.fields.len(),
                        parsed_rel.references.len()
                    ),
                });
            }
            let Some(target_mid) = intermediates.get(&f.base_type) else {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "@relation on '{src_name}.{}' targets unknown or ignored model '{}'",
                        f.name, f.base_type
                    ),
                });
            };

            let mut fk_columns = Vec::with_capacity(parsed_rel.fields.len());
            for lf in &parsed_rel.fields {
                let col = src_mid.field_to_col.get(lf).ok_or_else(|| ExtractError::Malformed {
                    reason: format!(
                        "@relation `fields` on '{src_name}.{}' references unknown scalar column '{lf}'",
                        f.name
                    ),
                })?;
                fk_columns.push(col.clone());
            }

            let mut ref_columns = Vec::with_capacity(parsed_rel.references.len());
            for rf in &parsed_rel.references {
                let col = target_mid
                    .field_to_col
                    .get(rf)
                    .ok_or_else(|| ExtractError::Malformed {
                        reason: format!(
                            "@relation `references` on '{src_name}.{}' references unknown column '{}.{}'",
                            f.name, f.base_type, rf
                        ),
                    })?;
                ref_columns.push(col.clone());
            }

            let is_unique_fk =
                src_mid.primary_key == fk_columns || src_mid.unique_keys.contains(&fk_columns);

            relations_by_model
                .entry(src_name.clone())
                .or_default()
                .push(PrismaRelationDef {
                    from_model: src_name.clone(),
                    from_table: src_mid.table_name.clone(),
                    from_field: f.name.clone(),
                    to_model: f.base_type.clone(),
                    to_table: target_mid.table_name.clone(),
                    relation_name: parsed_rel.name,
                    fk_columns,
                    ref_columns,
                    on_delete: parsed_rel.on_delete,
                    on_update: parsed_rel.on_update,
                    is_unique_fk,
                });
        }
    }

    // Build sorted tables (`tables`) and deterministic `SqlConfig` + `Cisg`.
    let mut tables: Vec<PrismaTableDef> = intermediates
        .into_iter()
        .map(|(model_name, mid)| {
            let tenant_column = mid
                .columns
                .iter()
                .find(|c| c.is_tenant_key)
                .map(|c| c.name.clone());
            let has_tenant_id = tenant_column.is_some();
            let relations = relations_by_model.remove(&model_name).unwrap_or_default();
            PrismaTableDef {
                model_name,
                table_name: mid.table_name,
                gap_name: mid.gap_name,
                columns: mid.columns,
                primary_key: mid.primary_key,
                unique_keys: mid.unique_keys,
                indexes: mid.indexes,
                has_tenant_id,
                tenant_column,
                relations,
                doc: UntrustedText::from_raw(mid.raw.doc.clone()),
            }
        })
        .collect();
    tables.sort_by(|a, b| a.table_name.cmp(&b.table_name));

    let branch_id = resolve_branch_id(options.branch_id.clone(), &src.location_canonical)?;
    let connector_id = format!("prisma-{}", branch_id.as_str());

    let mut sql_ops = Vec::new();
    let mut used_sql_op_names = BTreeSet::new();
    let mut tenant_aware_tables = Vec::new();

    for tbl in &tables {
        if tbl.has_tenant_id {
            tenant_aware_tables.push(tbl.table_name.clone());
        }
        let op_cols: Vec<PrismaSqlConfigColumn> = tbl
            .columns
            .iter()
            .map(|c| PrismaSqlConfigColumn {
                name: c.name.clone(),
                sql_type: c.sql_type,
                nullable: c.nullable,
            })
            .collect();

        // Effective key columns for SQL operations (`gap-ngc-sql` requires non-empty `key_columns`).
        let effective_key_cols = if !tbl.primary_key.is_empty() {
            tbl.primary_key.clone()
        } else if let Some(first_uk) = tbl.unique_keys.first() {
            first_uk.clone()
        } else if let Some(first_col) = tbl.columns.first() {
            vec![first_col.name.clone()]
        } else {
            Vec::new()
        };

        if !tbl.primary_key.is_empty() || !tbl.unique_keys.is_empty() {
            let pk_suffix = effective_key_cols.join("_");
            let get_base = sanitize_sql_ident(
                &format!("get_{}_by_{pk_suffix}", tbl.table_name),
                "get_by_key",
            );
            let get_name = allocate_unique_sql_name(&get_base, &mut used_sql_op_names);
            sql_ops.push(PrismaSqlOperationConfig {
                name: get_name,
                kind: "get_by_key",
                table: tbl.table_name.clone(),
                columns: op_cols.clone(),
                key_columns: effective_key_cols.clone(),
                row_cap: 1,
                statement_timeout_ms: DEFAULT_STATEMENT_TIMEOUT_MS,
                simulated_latency_ms: 0,
            });
        }

        let list_base = sanitize_sql_ident(&format!("list_{}", tbl.table_name), "list_table");
        let list_name = allocate_unique_sql_name(&list_base, &mut used_sql_op_names);
        sql_ops.push(PrismaSqlOperationConfig {
            name: list_name,
            kind: "list",
            table: tbl.table_name.clone(),
            columns: op_cols,
            key_columns: effective_key_cols,
            row_cap: DEFAULT_ROW_CAP,
            statement_timeout_ms: DEFAULT_STATEMENT_TIMEOUT_MS,
            simulated_latency_ms: 0,
        });
    }

    let sql_config = PrismaSqlConfig {
        connector_id,
        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
        dialect,
        dsn,
        max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        max_batch_size: DEFAULT_MAX_BATCH_SIZE,
        max_page_size: DEFAULT_MAX_PAGE_SIZE,
        max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        tenant_aware_tables,
        operations: sql_ops,
    };

    let cisg = assemble_prisma_cisg(src, &enums, &tables, &sql_config, limits, started)?;
    let candidate_joins = cisg.candidate_joins.clone();

    let notes = format!(
        "prisma-psl dialect={} tables={} ops={} joins={}",
        dialect.as_str(),
        tables.len(),
        sql_config.operations.len(),
        candidate_joins.len()
    );

    let branch_proposal = PrismaBranchProposal {
        branch_id: branch_id.clone(),
        tenant_id: options.tenant_id.clone(),
        proposal: ProposeSourceInput {
            kind: Protocol::Sql,
            location: src.location_canonical.clone(),
            branch: Some(branch_id),
            trust: TrustTier::T2,
            notes: Some(notes),
        },
        dialect,
        table_count: tables.len(),
        operation_count: sql_config.operations.len(),
        candidate_join_count: candidate_joins.len(),
    };

    Ok(PrismaExtraction {
        source_hash: src.source_hash().to_owned(),
        datasources,
        enums,
        tables,
        sql_config,
        candidate_joins,
        branch_proposal,
        cisg,
    })
}

fn assemble_prisma_cisg(
    src: &SourceHandle,
    enums: &[PrismaEnumDef],
    tables: &[PrismaTableDef],
    sql_config: &PrismaSqlConfig,
    limits: &ExtractLimits,
    started: Instant,
) -> Result<Cisg, ExtractError> {
    let mut types = Vec::new();
    let mut keys = Vec::new();
    let mut operations = Vec::new();
    let mut docs = Vec::new();
    let mut candidate_joins = Vec::new();
    let mut used_op_names = BTreeSet::new();
    let mut extra_scalars = BTreeSet::new();

    for en in enums {
        check_deadline(started, limits)?;
        types.push(TypeDef {
            name: en.name.clone(),
            kind: "ENUM".to_owned(),
            fields: Vec::new(),
            enum_values: en.values.clone(),
            json_schema: None,
            description: en.doc.clone(),
        });
        if !en.doc.text.is_empty() {
            docs.push(DocBlob {
                id: format!("enum-{}", en.name),
                source: src.location_canonical.clone(),
                content: en.doc.clone(),
            });
        }
    }

    let model_to_gap: BTreeMap<&str, &str> = tables
        .iter()
        .map(|t| (t.model_name.as_str(), t.gap_name.as_str()))
        .collect();

    for tbl in tables {
        check_deadline(started, limits)?;
        if !tbl.doc.text.is_empty() {
            docs.push(DocBlob {
                id: format!("model-{}", tbl.table_name),
                source: src.location_canonical.clone(),
                content: tbl.doc.clone(),
            });
        }

        let mut col_types: BTreeMap<String, TypeRef> = BTreeMap::new();
        let fields: Vec<FieldDef> = tbl
            .columns
            .iter()
            .map(|col| {
                let mut base_ty = named(&col.graphql_type);
                if col.sql_type == PrismaSqlType::Json && col.graphql_type == "JSON" {
                    extra_scalars.insert("JSON");
                }
                if col.graphql_type == "DateTime" {
                    extra_scalars.insert("DateTime");
                }
                if col.graphql_type == "Bytes" {
                    extra_scalars.insert("Bytes");
                }
                if col.graphql_type == "Decimal" {
                    extra_scalars.insert("Decimal");
                }
                if col.graphql_type == "Int64" {
                    extra_scalars.insert("Int64");
                }
                if col.is_list {
                    base_ty = TypeRef::List(Box::new(non_null(base_ty)));
                }
                let field_type = if col.nullable {
                    base_ty
                } else {
                    non_null(base_ty)
                };
                col_types.insert(col.name.clone(), field_type.clone());
                FieldDef {
                    name: col.name.clone(),
                    field_type,
                    description: col.doc.clone(),
                    is_pii: false,
                }
            })
            .collect();

        types.push(TypeDef {
            name: tbl.gap_name.clone(),
            kind: "OBJECT".to_owned(),
            fields,
            enum_values: Vec::new(),
            json_schema: None,
            description: tbl.doc.clone(),
        });

        if !tbl.primary_key.is_empty() {
            keys.push(KeyDef {
                type_name: tbl.gap_name.clone(),
                fields: tbl.primary_key.clone(),
                primary: true,
            });
        }
        for uk in &tbl.unique_keys {
            if uk != &tbl.primary_key {
                keys.push(KeyDef {
                    type_name: tbl.gap_name.clone(),
                    fields: uk.clone(),
                    primary: false,
                });
            }
        }

        // Emit CISG Query operations mirroring `sql_config.operations`.
        for op_cfg in sql_config
            .operations
            .iter()
            .filter(|op| op.table == tbl.table_name)
        {
            let op_name = allocate_unique_name(&op_cfg.name, &mut used_op_names);
            let mut native = BTreeMap::new();
            native.insert(
                "table".to_owned(),
                CisgValue::String(tbl.table_name.clone()),
            );
            native.insert("mode".to_owned(), CisgValue::String(op_cfg.kind.to_owned()));
            if let Some(tc) = &tbl.tenant_column {
                native.insert("tenant_column".to_owned(), CisgValue::String(tc.clone()));
            }

            if op_cfg.kind == "get_by_key" {
                let args: Vec<ArgDef> = op_cfg
                    .key_columns
                    .iter()
                    .map(|kc| ArgDef {
                        name: kc.clone(),
                        arg_type: col_types
                            .get(kc)
                            .cloned()
                            .unwrap_or_else(|| non_null(named("String"))),
                        default_value: None,
                        description: UntrustedText::from_raw(format!("Lookup key column {kc}")),
                    })
                    .collect();
                operations.push(OperationDef {
                    name: op_name,
                    kind: OpKind::Query,
                    args,
                    result: named(&tbl.gap_name),
                    description: UntrustedText::from_raw(format!(
                        "Fetch a single {} row by key",
                        tbl.table_name
                    )),
                    side_effect: SideEffectLevel::None,
                    idempotent: Some(true),
                    pagination: Pagination::None,
                    key_fields: op_cfg.key_columns.clone(),
                    examples: Vec::new(),
                    native_ref: CisgValue::Object(native),
                });
            } else {
                operations.push(OperationDef {
                    name: op_name,
                    kind: OpKind::Query,
                    args: vec![
                        ArgDef {
                            name: "limit".to_owned(),
                            arg_type: named("Int"),
                            default_value: None,
                            description: UntrustedText::from_raw("Maximum rows to return"),
                        },
                        ArgDef {
                            name: "offset".to_owned(),
                            arg_type: named("Int"),
                            default_value: None,
                            description: UntrustedText::from_raw("Row offset"),
                        },
                    ],
                    result: non_null(TypeRef::List(Box::new(non_null(named(&tbl.gap_name))))),
                    description: UntrustedText::from_raw(format!(
                        "List rows from {} with offset/limit pagination",
                        tbl.table_name
                    )),
                    side_effect: SideEffectLevel::None,
                    idempotent: Some(true),
                    pagination: Pagination::OffsetLimit {
                        offset_arg: "offset".to_owned(),
                        limit_arg: "limit".to_owned(),
                    },
                    key_fields: op_cfg.key_columns.clone(),
                    examples: Vec::new(),
                    native_ref: CisgValue::Object(native),
                });
            }
        }

        for rel in &tbl.relations {
            let target_gap = model_to_gap
                .get(rel.to_model.as_str())
                .copied()
                .unwrap_or(rel.to_model.as_str());
            candidate_joins.push(CandidateJoin {
                from: FieldRef {
                    type_name: tbl.gap_name.clone(),
                    field_path: rel.fk_columns.join(","),
                },
                to: FieldRef {
                    type_name: target_gap.to_owned(),
                    field_path: rel.ref_columns.join(","),
                },
                cardinality: if rel.is_unique_fk {
                    JoinCardinality::OneToOne
                } else {
                    JoinCardinality::ManyToOne
                },
                evidence: JoinEvidence::Fk,
            });
        }
    }

    for scalar in extra_scalars {
        types.push(TypeDef {
            name: scalar.to_owned(),
            kind: "SCALAR".to_owned(),
            fields: Vec::new(),
            enum_values: Vec::new(),
            json_schema: None,
            description: UntrustedText::from_raw(format!("Prisma {scalar} scalar")),
        });
    }

    let mut cisg = Cisg {
        source: SourceRef {
            kind: Protocol::Sql,
            location_canonical: src.location_canonical.clone(),
            source_hash: src.source_hash().to_owned(),
        },
        extractor: PrismaSchemaExtractor.extractor_info(),
        types,
        operations,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        keys,
        candidate_joins,
        docs,
    };
    cisg.canonicalize();
    enforce_cisg_item_budget(&cisg, limits)?;
    Ok(cisg)
}

fn parse_datasources(blocks: &[PslKeyValueBlock]) -> Result<Vec<PrismaDatasource>, ExtractError> {
    let mut out = Vec::with_capacity(blocks.len());
    for b in blocks {
        let provider = match b.props.get("provider") {
            Some(PslExpr::String(p)) if !p.trim().is_empty() => p.trim().to_owned(),
            Some(_) => {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "datasource '{}' provider must be a non-empty string",
                        b.name
                    ),
                });
            }
            None => "postgresql".to_owned(),
        };

        let dialect = match provider.to_ascii_lowercase().as_str() {
            "sqlite" => PrismaSqlDialect::Sqlite,
            "postgresql" | "postgres" | "cockroachdb" | "mysql" | "sqlserver" => {
                PrismaSqlDialect::Postgres
            }
            other => {
                return Err(ExtractError::Malformed {
                    reason: format!("unsupported Prisma datasource provider '{other}'"),
                });
            }
        };

        let (dsn_redacted, uses_env_url) = match b.props.get("url") {
            Some(PslExpr::String(raw_url)) => (redact_dsn_credentials(raw_url), false),
            Some(PslExpr::Call { name, args }) if name == "env" => {
                let var = match args.first() {
                    Some(PslArg {
                        value: PslExpr::String(v),
                        ..
                    }) if !v.trim().is_empty() => v.trim().to_owned(),
                    _ => "DATABASE_URL".to_owned(),
                };
                (format!("${{{var}}}"), true)
            }
            Some(other) => (redact_dsn_credentials(&other.render()), false),
            None => (
                match dialect {
                    PrismaSqlDialect::Sqlite => ":memory:".to_owned(),
                    PrismaSqlDialect::Postgres => "${DATABASE_URL}".to_owned(),
                },
                dialect == PrismaSqlDialect::Postgres,
            ),
        };

        out.push(PrismaDatasource {
            name: b.name.clone(),
            provider,
            dialect,
            dsn_redacted,
            uses_env_url,
        });
    }
    Ok(out)
}

fn redact_dsn_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return trimmed.to_owned();
    };
    let scheme = &trimmed[..scheme_pos];
    let after_scheme = &trimmed[scheme_pos + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];

    let scrubbed_authority = if let Some(at_pos) = authority.rfind('@') {
        format!("***@{}", &authority[at_pos + 1..])
    } else {
        authority.to_owned()
    };

    let (path_and_query, fragment) = match rest.find('#') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let scrubbed_path_query = match path_and_query.find('?') {
        Some(q_idx) => {
            let path = &path_and_query[..q_idx];
            let query = &path_and_query[q_idx + 1..];
            let redacted_pairs: Vec<String> = query
                .split('&')
                .map(|pair| {
                    if let Some((k, _)) = pair.split_once('=')
                        && matches!(
                            k.to_ascii_lowercase().as_str(),
                            "password"
                                | "pass"
                                | "pwd"
                                | "secret"
                                | "token"
                                | "api_key"
                                | "apikey"
                                | "key"
                        )
                    {
                        return format!("{k}=***");
                    }
                    pair.to_owned()
                })
                .collect();
            format!("{path}?{}", redacted_pairs.join("&"))
        }
        None => path_and_query.to_owned(),
    };

    format!("{scheme}://{scrubbed_authority}{scrubbed_path_query}{fragment}")
}

fn extract_map_attr(attrs: &[PslAttr], line: usize) -> Result<Option<String>, ExtractError> {
    let Some(attr) = attrs.iter().find(|a| a.name == "map") else {
        return Ok(None);
    };
    let Some(arg) = attr
        .args
        .iter()
        .find(|a| a.name.is_none() || a.name.as_deref() == Some("name"))
    else {
        return Err(ExtractError::Malformed {
            reason: format!("@map / @@map attribute missing string name at line {line}"),
        });
    };
    match &arg.value {
        PslExpr::String(s) if !s.trim().is_empty() => Ok(Some(s.trim().to_owned())),
        _ => Err(ExtractError::Malformed {
            reason: format!("@map / @@map name must be a non-empty string at line {line}"),
        }),
    }
}

fn resolve_attr_field_list(
    attr: &PslAttr,
    field_to_col: &BTreeMap<String, String>,
    model_name: &str,
) -> Result<Vec<String>, ExtractError> {
    let Some(list_arg) = attr
        .args
        .iter()
        .find(|a| a.name.is_none() || a.name.as_deref() == Some("fields"))
    else {
        return Err(ExtractError::Malformed {
            reason: format!(
                "@@{} on model '{model_name}' at line {} missing field list",
                attr.name, attr.line
            ),
        });
    };
    let PslExpr::Array(items) = &list_arg.value else {
        return Err(ExtractError::Malformed {
            reason: format!(
                "@@{} field list on model '{model_name}' at line {} must be `[...]`",
                attr.name, attr.line
            ),
        });
    };
    if items.is_empty() {
        return Err(ExtractError::Malformed {
            reason: format!(
                "@@{} field list on model '{model_name}' at line {} must not be empty",
                attr.name, attr.line
            ),
        });
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let ident = match item {
            PslExpr::Ident(id) => id.clone(),
            PslExpr::Call { name, .. } => name.clone(), // e.g. `createdAt(sort: Desc)`
            _ => {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "invalid field entry inside @@{} on model '{model_name}' at line {}",
                        attr.name, attr.line
                    ),
                });
            }
        };
        let col = field_to_col
            .get(&ident)
            .ok_or_else(|| ExtractError::Malformed {
                reason: format!(
                    "@@{} on model '{model_name}' at line {} references unknown scalar column '{ident}'",
                    attr.name, attr.line
                ),
            })?;
        out.push(col.clone());
    }
    Ok(out)
}

fn extract_model_indexes(
    m: &PslModel,
    field_to_col: &BTreeMap<String, String>,
) -> Result<Vec<Vec<String>>, ExtractError> {
    let mut indexes = Vec::new();
    for attr in &m.block_attrs {
        if attr.name == "index" || attr.name == "fulltext" {
            let cols = resolve_attr_field_list(attr, field_to_col, &m.name)?;
            if !indexes.contains(&cols) {
                indexes.push(cols);
            }
        }
    }
    Ok(indexes)
}

struct ParsedRelationArgs {
    name: Option<String>,
    fields: Vec<String>,
    references: Vec<String>,
    on_delete: Option<String>,
    on_update: Option<String>,
}

fn parse_relation_attr(
    attr: &PslAttr,
    model_name: &str,
    field_name: &str,
) -> Result<ParsedRelationArgs, ExtractError> {
    let mut name = None;
    let mut fields = Vec::new();
    let mut references = Vec::new();
    let mut on_delete = None;
    let mut on_update = None;

    for arg in &attr.args {
        match arg.name.as_deref() {
            None | Some("name") => {
                if let PslExpr::String(s) = &arg.value {
                    name = Some(s.clone());
                } else {
                    return Err(ExtractError::Malformed {
                        reason: format!(
                            "@relation name on '{model_name}.{field_name}' at line {} must be a string",
                            attr.line
                        ),
                    });
                }
            }
            Some("fields") => {
                fields =
                    extract_ident_array(&arg.value, model_name, field_name, "fields", attr.line)?;
            }
            Some("references") => {
                references = extract_ident_array(
                    &arg.value,
                    model_name,
                    field_name,
                    "references",
                    attr.line,
                )?;
            }
            Some("onDelete") => {
                on_delete = Some(arg.value.render());
            }
            Some("onUpdate") => {
                on_update = Some(arg.value.render());
            }
            Some("map") => {
                if !matches!(arg.value, PslExpr::String(_)) {
                    return Err(ExtractError::Malformed {
                        reason: format!(
                            "@relation(map: ...) on '{model_name}.{field_name}' must be a string"
                        ),
                    });
                }
            }
            Some(other) => {
                return Err(ExtractError::Malformed {
                    reason: format!(
                        "unsupported @relation argument '{other}' on '{model_name}.{field_name}'"
                    ),
                });
            }
        }
    }

    Ok(ParsedRelationArgs {
        name,
        fields,
        references,
        on_delete,
        on_update,
    })
}

fn extract_ident_array(
    expr: &PslExpr,
    model_name: &str,
    field_name: &str,
    arg_name: &str,
    line: usize,
) -> Result<Vec<String>, ExtractError> {
    let PslExpr::Array(items) = expr else {
        return Err(ExtractError::Malformed {
            reason: format!(
                "@relation({arg_name}: ...) on '{model_name}.{field_name}' at line {line} must be an identifier list `[...]`"
            ),
        });
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let PslExpr::Ident(ident) = item else {
            return Err(ExtractError::Malformed {
                reason: format!(
                    "@relation({arg_name}: ...) entry on '{model_name}.{field_name}' at line {line} must be a field identifier"
                ),
            });
        };
        out.push(ident.clone());
    }
    Ok(out)
}

fn map_prisma_field_type(
    base_type: &str,
    is_list: bool,
    native_type: Option<&str>,
    default_expr: Option<&str>,
    enums: &BTreeMap<String, PrismaEnumDef>,
    composite_names: &BTreeSet<String>,
) -> Result<(PrismaSqlType, String), ExtractError> {
    if enums.contains_key(base_type) {
        let sql = if is_list {
            PrismaSqlType::Json
        } else {
            PrismaSqlType::Text
        };
        return Ok((sql, base_type.to_owned()));
    }

    if composite_names.contains(base_type) {
        return Ok((PrismaSqlType::Json, "JSON".to_owned()));
    }

    let native_lower = native_type.unwrap_or("").to_ascii_lowercase();
    let default_lower = default_expr.unwrap_or("").to_ascii_lowercase();

    let (sql_ty, gql_ty) = match base_type {
        "String" => {
            if is_list {
                (PrismaSqlType::Json, "String")
            } else if native_lower.contains("uuid") || default_lower.contains("uuid(") {
                (PrismaSqlType::Uuid, "ID")
            } else {
                (PrismaSqlType::Text, "String")
            }
        }
        "Int" => {
            if is_list {
                (PrismaSqlType::Json, "Int")
            } else if native_lower.contains("bigint") {
                (PrismaSqlType::Integer, "Int64")
            } else {
                (PrismaSqlType::Integer, "Int")
            }
        }
        "BigInt" => {
            if is_list {
                (PrismaSqlType::Json, "Int64")
            } else {
                (PrismaSqlType::Integer, "Int64")
            }
        }
        "Float" => {
            if is_list {
                (PrismaSqlType::Json, "Float")
            } else {
                (PrismaSqlType::Float, "Float")
            }
        }
        "Decimal" => {
            if is_list {
                (PrismaSqlType::Json, "Decimal")
            } else {
                (PrismaSqlType::Float, "Decimal")
            }
        }
        "Boolean" => {
            if is_list {
                (PrismaSqlType::Json, "Boolean")
            } else {
                (PrismaSqlType::Boolean, "Boolean")
            }
        }
        "DateTime" => {
            if is_list {
                (PrismaSqlType::Json, "DateTime")
            } else {
                (PrismaSqlType::Timestamp, "DateTime")
            }
        }
        "Json" => (PrismaSqlType::Json, "JSON"),
        "Bytes" => (PrismaSqlType::Bytes, "Bytes"),
        other => {
            return Err(ExtractError::Malformed {
                reason: format!("unknown Prisma scalar or model type '{other}'"),
            });
        }
    };

    Ok((sql_ty, gql_ty.to_owned()))
}

fn is_tenant_identifier(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    lower == "tenant_id" || lower == "tenantid"
}

fn sanitize_sql_ident(raw: &str, fallback: &str) -> String {
    let base = sanitize_identifier(raw, fallback);
    if base.len() <= MAX_SQL_IDENTIFIER_LEN {
        return base;
    }
    truncate_sql_ident(&base, MAX_SQL_IDENTIFIER_LEN)
}

fn truncate_sql_ident(ident: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in ident.chars() {
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() { "id".to_owned() } else { out }
}

fn allocate_unique_sql_name(base: &str, used: &mut BTreeSet<String>) -> String {
    let candidate = sanitize_sql_ident(base, "col");
    if used.insert(candidate.clone()) {
        return candidate;
    }
    let mut n = 2usize;
    loop {
        let mut suffix = String::new();
        let _ = write!(&mut suffix, "_{n}");
        let stem_budget = MAX_SQL_IDENTIFIER_LEN.saturating_sub(suffix.len());
        let mut full = truncate_sql_ident(&candidate, stem_budget);
        full.push_str(&suffix);
        if used.insert(full.clone()) {
            return full;
        }
        n += 1;
    }
}

fn resolve_branch_id(
    explicit: Option<BranchId>,
    location_canonical: &str,
) -> Result<BranchId, ExtractError> {
    if let Some(b) = explicit {
        return Ok(b);
    }
    let stem = location_canonical
        .rsplit('/')
        .next()
        .unwrap_or("prisma")
        .strip_suffix(".prisma")
        .unwrap_or("prisma");
    let mut slug = String::new();
    let mut last_dash = true;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() || !slug.as_bytes()[0].is_ascii_alphabetic() {
        slug = format!("prisma-{slug}");
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if slug.len() > 63 {
        slug.truncate(63);
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if let Ok(branch) = BranchId::new(&slug) {
        return Ok(branch);
    }
    BranchId::new("prisma-schema").map_err(|_| ExtractError::Malformed {
        reason: "unable to derive valid BranchId for Prisma schema".to_owned(),
    })
}

#[cfg(test)]
mod tests;
