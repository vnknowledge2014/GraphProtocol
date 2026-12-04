//! Read-only SurrealDB 3.x schema introspection (`INFO FOR DB;`, `INFO FOR TABLE <name>;`),
//! GraphQL SDL generation, [`OperationDescriptor`] mapping, and deterministic BLAKE3 `spec_hash`
//! (`DATA-008`, `NGC-010`, `GQL-004`).

use std::collections::{BTreeMap, BTreeSet};

use gap_core::error::NgcErrorCode;
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_proto::ngc::v1::{OpKind, OperationDescriptor, PaginationKind, SideEffectHint};
use gap_sec::vault::Redactor;
use serde_json::{Map, Value, json};

use crate::config::{SurrealConfig, is_valid_surreal_ident, validate_surreal_ident};
use crate::error::sanitize_upstream_error;
use crate::transport::{SurrealTransport, extract_final_result};

/// Classification of an introspected SurrealDB table (`DATA-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SurrealTableKind {
    /// Standard SurrealDB document/record table (`TYPE NORMAL` or `TYPE ANY`).
    Document,
    /// Graph edge table (`TYPE RELATION`, carrying `in` and `out` record links).
    Relation,
}

impl SurrealTableKind {
    /// Canonical lowercase label for metadata annotations.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Relation => "relation",
        }
    }
}

/// Normalized SurrealQL field type mapped to GraphQL SDL and JSON Schema (`DATA-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurrealFieldType {
    /// `string`, `uuid`, `datetime`, or `duration`.
    String,
    /// `int`.
    Int,
    /// `float`, `decimal`, or `number`.
    Float,
    /// `bool`.
    Bool,
    /// `record` or `record<table_a | table_b>`.
    Record(Vec<String>),
    /// `array<T>` or `set<T>`.
    Array(Box<SurrealFieldType>),
    /// `object`, `any`, `bytes`, or composite structure.
    Json,
}

impl SurrealFieldType {
    /// GraphQL SDL scalar/list representation (without outer `!`).
    #[must_use]
    pub fn graphql_type(&self) -> String {
        match self {
            Self::String => "String".to_owned(),
            Self::Int => "Int".to_owned(),
            Self::Float => "Float".to_owned(),
            Self::Bool => "Boolean".to_owned(),
            Self::Record(_) => "ID".to_owned(),
            Self::Array(inner) => format!("[{}!]", inner.graphql_type()),
            Self::Json => "JSON".to_owned(),
        }
    }

    /// JSON Schema representation for [`OperationDescriptor`] input/output schemas.
    #[must_use]
    pub fn json_schema(&self, nullable: bool) -> Value {
        let base = match self {
            Self::String | Self::Record(_) => json!("string"),
            Self::Int => json!("integer"),
            Self::Float => json!("number"),
            Self::Bool => json!("boolean"),
            Self::Array(inner) => {
                return if nullable {
                    json!({
                        "type": ["array", "null"],
                        "items": inner.json_schema(false)
                    })
                } else {
                    json!({
                        "type": "array",
                        "items": inner.json_schema(false)
                    })
                };
            }
            Self::Json => json!("object"),
        };
        if nullable {
            json!({ "type": [base, "null"] })
        } else {
            json!({ "type": base })
        }
    }

    /// Canonical string used in deterministic BLAKE3 schema hashing.
    #[must_use]
    pub fn canonical_tag(&self) -> String {
        match self {
            Self::String => "string".to_owned(),
            Self::Int => "int".to_owned(),
            Self::Float => "float".to_owned(),
            Self::Bool => "bool".to_owned(),
            Self::Record(targets) => {
                if targets.is_empty() {
                    "record".to_owned()
                } else {
                    format!("record<{}>", targets.join("|"))
                }
            }
            Self::Array(inner) => format!("array<{}>", inner.canonical_tag()),
            Self::Json => "json".to_owned(),
        }
    }
}

/// Field definition parsed from SurrealDB `INFO FOR TABLE <name>;`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurrealField {
    /// Validated SurrealQL field identifier.
    pub name: String,
    /// Normalized field type.
    pub field_type: SurrealFieldType,
    /// Whether the field is nullable (`option<T>`).
    pub nullable: bool,
}

/// Table metadata discovered via `INFO FOR DB;` and `INFO FOR TABLE <name>;` (`DATA-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurrealTable {
    /// Validated SurrealQL table name (`[A-Za-z_][A-Za-z0-9_]*`).
    pub name: String,
    /// Document vs `TYPE RELATION` graph edge table.
    pub kind: SurrealTableKind,
    /// Whether SurrealDB declared the table `SCHEMAFULL` (enforces strict field allowlist).
    pub schemafull: bool,
    /// Declared fields (`BTreeMap` for deterministic ordering).
    pub fields: BTreeMap<String, SurrealField>,
    /// Allowed source vertex tables on a `TYPE RELATION` edge (`IN ...`).
    pub in_tables: Vec<String>,
    /// Allowed target vertex tables on a `TYPE RELATION` edge (`OUT ...`).
    pub out_tables: Vec<String>,
}

impl SurrealTable {
    /// Creates a new document table metadata entry.
    #[must_use]
    pub fn document(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: SurrealTableKind::Document,
            schemafull: false,
            fields: BTreeMap::new(),
            in_tables: Vec::new(),
            out_tables: Vec::new(),
        }
    }

    /// Creates a new `TYPE RELATION` edge table metadata entry.
    #[must_use]
    pub fn relation(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: SurrealTableKind::Relation,
            schemafull: false,
            fields: BTreeMap::new(),
            in_tables: Vec::new(),
            out_tables: Vec::new(),
        }
    }

    /// Marks the table as `SCHEMAFULL` or `SCHEMALESS`.
    #[must_use]
    pub const fn with_schemafull(mut self, schemafull: bool) -> Self {
        self.schemafull = schemafull;
        self
    }

    /// Registers a typed field on this table.
    #[must_use]
    pub fn with_field(
        mut self,
        name: impl Into<String>,
        field_type: SurrealFieldType,
        nullable: bool,
    ) -> Self {
        let name = name.into();
        self.fields.insert(
            name.clone(),
            SurrealField {
                name,
                field_type,
                nullable,
            },
        );
        self
    }

    /// Sets `IN` vertex tables for a `TYPE RELATION` edge table.
    #[must_use]
    pub fn with_in_tables<I, S>(mut self, tables: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.in_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `OUT` vertex tables for a `TYPE RELATION` edge table.
    #[must_use]
    pub fn with_out_tables<I, S>(mut self, tables: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.out_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// Checks whether `field` is permitted for selection, filtering, or ordering on this table.
    ///
    /// When `self.fields` is empty and `!self.schemafull` (e.g., seeded allowlist without
    /// `INFO FOR TABLE` field defs or a `SCHEMALESS` table), any valid SurrealQL identifier
    /// (`[A-Za-z_][A-Za-z0-9_]*`) is accepted. Otherwise, `field` must exist in `self.fields`,
    /// be `"id"`, `tenant_field`, or (for `TYPE RELATION`) `"in"` / `"out"`.
    #[must_use]
    pub fn is_field_allowed(&self, field: &str, tenant_field: &str) -> bool {
        if !is_valid_surreal_ident(field) {
            return false;
        }
        if field == "id" || field == tenant_field {
            return true;
        }
        if self.kind == SurrealTableKind::Relation && matches!(field, "in" | "out") {
            return true;
        }
        if self.fields.is_empty() && !self.schemafull {
            return true;
        }
        self.fields.contains_key(field)
    }
}

/// Introspected or config-seeded SurrealDB schema catalog (`DATA-008`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SurrealSchema {
    /// All known document and relation tables keyed by SurrealQL table name.
    pub tables: BTreeMap<String, SurrealTable>,
}

impl SurrealSchema {
    /// Creates an empty [`SurrealSchema`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a [`SurrealSchema`] from explicit `config.allowed_tables` and
    /// `config.allowed_relations` before live `Describe` introspection runs.
    #[must_use]
    pub fn from_config(config: &SurrealConfig) -> Self {
        let mut tables = BTreeMap::new();
        for tbl in &config.allowed_tables {
            if is_valid_surreal_ident(tbl) {
                tables.insert(tbl.clone(), SurrealTable::document(tbl.clone()));
            }
        }
        for rel in &config.allowed_relations {
            if is_valid_surreal_ident(rel) {
                tables.insert(rel.clone(), SurrealTable::relation(rel.clone()));
            }
        }
        Self { tables }
    }

    /// Inserts a [`SurrealTable`] into the schema catalog.
    pub fn insert_table(&mut self, table: SurrealTable) {
        self.tables.insert(table.name.clone(), table);
    }

    /// Looks up any table by name.
    #[must_use]
    pub fn table(&self, name: &str) -> Option<&SurrealTable> {
        self.tables.get(name)
    }

    /// Looks up a `TYPE RELATION` edge table by name.
    #[must_use]
    pub fn relation(&self, name: &str) -> Option<&SurrealTable> {
        self.tables
            .get(name)
            .filter(|tbl| tbl.kind == SurrealTableKind::Relation)
    }

    /// Iterates over all `TYPE RELATION` edge tables in deterministic sorted order.
    pub fn relations(&self) -> impl Iterator<Item = &SurrealTable> {
        self.tables
            .values()
            .filter(|tbl| tbl.kind == SurrealTableKind::Relation)
    }

    /// Discovers database tables and fields from SurrealDB 3.x using read-only `INFO FOR DB;` and
    /// `INFO FOR TABLE <name>;` statements (`DATA-008`).
    ///
    /// Table identifiers are strictly validated (`[A-Za-z_][A-Za-z0-9_]*`) before emitting
    /// `INFO FOR TABLE <name>;` and filtered against `config.allowed_tables` /
    /// `config.allowed_relations` when configured.
    pub async fn introspect<T: SurrealTransport + ?Sized>(
        transport: &T,
        config: &SurrealConfig,
        scope: &CallScope,
        redactor: &Redactor,
    ) -> NgcResult<Self> {
        let empty_params = BTreeMap::new();
        let db_res = transport
            .execute_sql("INFO FOR DB;", &empty_params, scope)
            .await?;
        let db_val = extract_final_result(db_res, redactor, Some(&config.endpoint))?;
        let tables_obj = db_val
            .get("tables")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                sanitize_upstream_error(
                    NgcErrorCode::UpstreamError,
                    "SurrealDB INFO FOR DB response missing `tables` object",
                    redactor,
                    Some(&config.endpoint),
                )
            })?;

        let explicit_allowlist = config.has_explicit_allowlist();
        let mut candidate_tables = Vec::new();
        for (raw_name, raw_def) in tables_obj {
            if !is_valid_surreal_ident(raw_name) {
                continue;
            }
            let mut tbl = parse_table_definition(raw_name, raw_def);
            if explicit_allowlist {
                let allowed_as_doc = tbl.kind == SurrealTableKind::Document
                    && config.allowed_tables.contains(raw_name);
                let allowed_as_rel = tbl.kind == SurrealTableKind::Relation
                    && config.allowed_relations.contains(raw_name);
                if !allowed_as_doc && !allowed_as_rel {
                    continue;
                }
            }
            // Validate identifier explicitly before emitting `INFO FOR TABLE`.
            let ident = validate_surreal_ident(&tbl.name, "table")?;
            tbl.name = ident.to_owned();
            candidate_tables.push(tbl);
        }

        let mut schema = Self::new();
        for mut tbl in candidate_tables {
            let stmt = format!("INFO FOR TABLE {};", tbl.name);
            let tbl_res = transport.execute_sql(&stmt, &empty_params, scope).await?;
            let tbl_val = extract_final_result(tbl_res, redactor, Some(&config.endpoint))?;
            populate_table_fields(&mut tbl, &tbl_val);

            // Re-check explicit allowlist if `INFO FOR TABLE` revealed `in`+`out` relation semantics
            // on a table whose `INFO FOR DB` lacked `TYPE RELATION`.
            if explicit_allowlist {
                let allowed = match tbl.kind {
                    SurrealTableKind::Document => config.allowed_tables.contains(&tbl.name),
                    SurrealTableKind::Relation => config.allowed_relations.contains(&tbl.name),
                };
                if !allowed {
                    continue;
                }
            }
            schema.insert_table(tbl);
        }

        Ok(schema)
    }

    /// Generates the branch-local GraphQL SDL describing discovered tables, `TYPE RELATION` edge
    /// traversal queries, and guarded mutations (when `!config.read_only`) (`DATA-008`, `GQL-004`).
    #[must_use]
    pub fn build_sdl(&self, config: &SurrealConfig) -> String {
        let mut out = String::new();
        out.push_str("enum SurrealTraverseDirection {\n  OUT\n  IN\n  BOTH\n}\n\n");
        if !config.read_only {
            out.push_str("type SurrealDeleteResult {\n  deleted: Int!\n}\n\n");
        }

        let type_names = self.unique_graphql_type_names();
        let mut query_fields = Vec::new();
        let mut mutation_fields = Vec::new();

        for (tbl_name, tbl) in &self.tables {
            let gql_type = type_names
                .get(tbl_name)
                .cloned()
                .unwrap_or_else(|| format!("{}Record", pascal_case(tbl_name)));
            out.push_str(&format!("type {gql_type} {{\n  id: ID!\n"));
            if tbl.kind == SurrealTableKind::Relation {
                if !tbl.fields.contains_key("in") {
                    out.push_str("  in: ID!\n");
                }
                if !tbl.fields.contains_key("out") {
                    out.push_str("  out: ID!\n");
                }
            }
            if !tbl.fields.contains_key(&config.tenant_field) {
                out.push_str(&format!("  {}: String!\n", config.tenant_field));
            }
            for field in tbl.fields.values() {
                if field.name == "id" {
                    continue;
                }
                let bang = if field.nullable { "" } else { "!" };
                out.push_str(&format!(
                    "  {}: {}{}\n",
                    field.name,
                    field.field_type.graphql_type(),
                    bang
                ));
            }
            out.push_str("}\n\n");

            query_fields.push(format!(
                "  get_{tbl_name}(id: ID!): {gql_type} @sideEffect(level: NONE) @cost(weight: 1)"
            ));
            query_fields.push(format!(
                "  list_{tbl_name}(filter: JSON, limit: Int, cursor: String): [{gql_type}!]! @sideEffect(level: NONE) @cost(weight: 3, listSize: {})",
                config.max_rows
            ));
            if tbl.kind == SurrealTableKind::Relation {
                query_fields.push(format!(
                    "  traverse_{tbl_name}(startId: ID!, startTable: String, direction: SurrealTraverseDirection = OUT, maxDepth: Int = 1, limit: Int): [JSON!]! @sideEffect(level: NONE) @cost(weight: 8, listSize: {})",
                    config.max_rows
                ));
            }

            if !config.read_only {
                match tbl.kind {
                    SurrealTableKind::Document => {
                        mutation_fields.push(format!(
                            "  create_{tbl_name}(data: JSON!): {gql_type}! @sideEffect(level: REVERSIBLE)"
                        ));
                        mutation_fields.push(format!(
                            "  update_{tbl_name}(id: ID!, data: JSON!): {gql_type}! @sideEffect(level: REVERSIBLE)"
                        ));
                        mutation_fields.push(format!(
                            "  delete_{tbl_name}(id: ID!): SurrealDeleteResult! @sideEffect(level: IRREVERSIBLE)"
                        ));
                    }
                    SurrealTableKind::Relation => {
                        mutation_fields.push(format!(
                            "  relate_{tbl_name}(inId: ID!, outId: ID!, data: JSON): {gql_type}! @sideEffect(level: REVERSIBLE)"
                        ));
                        mutation_fields.push(format!(
                            "  delete_{tbl_name}(id: ID!): SurrealDeleteResult! @sideEffect(level: IRREVERSIBLE)"
                        ));
                    }
                }
            }
        }

        let has_relations = self
            .tables
            .values()
            .any(|t| t.kind == SurrealTableKind::Relation);
        if has_relations {
            query_fields.push(format!(
                "  traverse(relation: String!, startId: ID!, startTable: String, direction: SurrealTraverseDirection = OUT, maxDepth: Int = 1, limit: Int): [JSON!]! @sideEffect(level: NONE) @cost(weight: 8, listSize: {})",
                config.max_rows
            ));
        }

        if query_fields.is_empty() {
            out.push_str("type Query {\n  surreal_ping: Boolean! @sideEffect(level: NONE)\n}\n");
        } else {
            out.push_str(&format!("type Query {{\n{}\n}}\n", query_fields.join("\n")));
        }

        if !config.read_only && !mutation_fields.is_empty() {
            out.push_str(&format!(
                "\ntype Mutation {{\n{}\n}}\n",
                mutation_fields.join("\n")
            ));
        }
        out
    }

    /// Builds [`OperationDescriptor`] entries matching [`Self::build_sdl`] 1:1 (`NGC-010`, `DATA-008`).
    #[must_use]
    pub fn build_operation_descriptors(&self, config: &SurrealConfig) -> Vec<OperationDescriptor> {
        let mut ops = Vec::new();
        for (tbl_name, tbl) in &self.tables {
            let mut annotations = std::collections::HashMap::new();
            annotations.insert("surreal_table".to_owned(), tbl_name.clone());
            annotations.insert("table_kind".to_owned(), tbl.kind.as_str().to_owned());

            let row_schema = table_output_schema(tbl, &config.tenant_field);
            let get_input = json_schema_object(
                [("id".to_owned(), json!({ "type": "string" }))]
                    .into_iter()
                    .collect(),
                vec!["id"],
            );
            let list_input = json_schema_object(
                [
                    ("filter".to_owned(), json!({ "type": "object" })),
                    (
                        "limit".to_owned(),
                        json!({ "type": "integer", "minimum": 1, "maximum": config.max_rows }),
                    ),
                    ("cursor".to_owned(), json!({ "type": "string" })),
                ]
                .into_iter()
                .collect(),
                Vec::new(),
            );
            let key_fields = match tbl.kind {
                SurrealTableKind::Document => vec!["id".to_owned()],
                SurrealTableKind::Relation => {
                    vec!["id".to_owned(), "in".to_owned(), "out".to_owned()]
                }
            };

            ops.push(OperationDescriptor {
                name: format!("get_{tbl_name}"),
                kind: OpKind::Query as i32,
                description: format!("Fetch record from SurrealDB table `{tbl_name}` by ID"),
                input_schema: Some(json_map_to_prost_struct(&get_input)),
                output_schema: Some(json_map_to_prost_struct(&row_schema)),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 1,
                pagination: PaginationKind::PaginationNone as i32,
                key_fields: key_fields.clone(),
                annotations: annotations.clone(),
            });

            ops.push(OperationDescriptor {
                name: format!("list_{tbl_name}"),
                kind: OpKind::Query as i32,
                description: format!("Query records from SurrealDB table `{tbl_name}`"),
                input_schema: Some(json_map_to_prost_struct(&list_input)),
                output_schema: Some(json_map_to_prost_struct(&row_schema)),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 3,
                pagination: PaginationKind::PaginationCursor as i32,
                key_fields: key_fields.clone(),
                annotations: annotations.clone(),
            });

            if tbl.kind == SurrealTableKind::Relation {
                let trav_input = traverse_input_schema(false, config.max_depth, config.max_rows);
                let trav_output = traverse_output_schema();
                ops.push(OperationDescriptor {
                    name: format!("traverse_{tbl_name}"),
                    kind: OpKind::Query as i32,
                    description: format!(
                        "Bounded multi-hop RELATE graph traversal over edge table `{tbl_name}`"
                    ),
                    input_schema: Some(json_map_to_prost_struct(&trav_input)),
                    output_schema: Some(json_map_to_prost_struct(&trav_output)),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight: 8,
                    pagination: PaginationKind::PaginationNone as i32,
                    key_fields: Vec::new(),
                    annotations: annotations.clone(),
                });
            }

            if !config.read_only {
                let delete_input = json_schema_object(
                    [("id".to_owned(), json!({ "type": "string" }))]
                        .into_iter()
                        .collect(),
                    vec!["id"],
                );
                let delete_output = json_schema_object(
                    [("deleted".to_owned(), json!({ "type": "integer" }))]
                        .into_iter()
                        .collect(),
                    vec!["deleted"],
                );
                match tbl.kind {
                    SurrealTableKind::Document => {
                        let create_input = json_schema_object(
                            [("data".to_owned(), json!({ "type": "object" }))]
                                .into_iter()
                                .collect(),
                            vec!["data"],
                        );
                        let update_input = json_schema_object(
                            [
                                ("id".to_owned(), json!({ "type": "string" })),
                                ("data".to_owned(), json!({ "type": "object" })),
                            ]
                            .into_iter()
                            .collect(),
                            vec!["id", "data"],
                        );
                        ops.push(OperationDescriptor {
                            name: format!("create_{tbl_name}"),
                            kind: OpKind::Mutation as i32,
                            description: format!("Create record in SurrealDB table `{tbl_name}`"),
                            input_schema: Some(json_map_to_prost_struct(&create_input)),
                            output_schema: Some(json_map_to_prost_struct(&row_schema)),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: true,
                            compensation_operation: format!("delete_{tbl_name}"),
                            examples: Vec::new(),
                            cost_weight: 5,
                            pagination: PaginationKind::PaginationNone as i32,
                            key_fields: vec!["id".to_owned()],
                            annotations: annotations.clone(),
                        });
                        ops.push(OperationDescriptor {
                            name: format!("update_{tbl_name}"),
                            kind: OpKind::Mutation as i32,
                            description: format!("Update record in SurrealDB table `{tbl_name}`"),
                            input_schema: Some(json_map_to_prost_struct(&update_input)),
                            output_schema: Some(json_map_to_prost_struct(&row_schema)),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            supports_dry_run: true,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 5,
                            pagination: PaginationKind::PaginationNone as i32,
                            key_fields: vec!["id".to_owned()],
                            annotations: annotations.clone(),
                        });
                        ops.push(OperationDescriptor {
                            name: format!("delete_{tbl_name}"),
                            kind: OpKind::Mutation as i32,
                            description: format!("Delete record from SurrealDB table `{tbl_name}`"),
                            input_schema: Some(json_map_to_prost_struct(&delete_input)),
                            output_schema: Some(json_map_to_prost_struct(&delete_output)),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: true,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 5,
                            pagination: PaginationKind::PaginationNone as i32,
                            key_fields: vec!["id".to_owned()],
                            annotations: annotations.clone(),
                        });
                    }
                    SurrealTableKind::Relation => {
                        let relate_input = json_schema_object(
                            [
                                ("inId".to_owned(), json!({ "type": "string" })),
                                ("outId".to_owned(), json!({ "type": "string" })),
                                ("data".to_owned(), json!({ "type": "object" })),
                            ]
                            .into_iter()
                            .collect(),
                            vec!["inId", "outId"],
                        );
                        ops.push(OperationDescriptor {
                            name: format!("relate_{tbl_name}"),
                            kind: OpKind::Mutation as i32,
                            description: format!(
                                "Create RELATE edge in SurrealDB relation `{tbl_name}`"
                            ),
                            input_schema: Some(json_map_to_prost_struct(&relate_input)),
                            output_schema: Some(json_map_to_prost_struct(&row_schema)),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: true,
                            compensation_operation: format!("delete_{tbl_name}"),
                            examples: Vec::new(),
                            cost_weight: 5,
                            pagination: PaginationKind::PaginationNone as i32,
                            key_fields: vec!["id".to_owned()],
                            annotations: annotations.clone(),
                        });
                        ops.push(OperationDescriptor {
                            name: format!("delete_{tbl_name}"),
                            kind: OpKind::Mutation as i32,
                            description: format!(
                                "Delete edge from SurrealDB relation `{tbl_name}`"
                            ),
                            input_schema: Some(json_map_to_prost_struct(&delete_input)),
                            output_schema: Some(json_map_to_prost_struct(&delete_output)),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: true,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 5,
                            pagination: PaginationKind::PaginationNone as i32,
                            key_fields: vec!["id".to_owned()],
                            annotations: annotations.clone(),
                        });
                    }
                }
            }
        }

        if self
            .tables
            .values()
            .any(|t| t.kind == SurrealTableKind::Relation)
        {
            let mut annotations = std::collections::HashMap::new();
            annotations.insert("table_kind".to_owned(), "relation".to_owned());
            let trav_input = traverse_input_schema(true, config.max_depth, config.max_rows);
            let trav_output = traverse_output_schema();
            ops.push(OperationDescriptor {
                name: "traverse".to_owned(),
                kind: OpKind::Query as i32,
                description:
                    "Bounded multi-hop RELATE traversal across allow-listed SurrealDB edge tables"
                        .to_owned(),
                input_schema: Some(json_map_to_prost_struct(&trav_input)),
                output_schema: Some(json_map_to_prost_struct(&trav_output)),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 8,
                pagination: PaginationKind::PaginationNone as i32,
                key_fields: Vec::new(),
                annotations,
            });
        }

        ops
    }

    /// Computes a deterministic 64-hex BLAKE3 `spec_hash` over `config`, `sdl`, and introspected
    /// table/relation metadata (`NGC-010`, `DATA-008`).
    #[must_use]
    pub fn compute_spec_hash(&self, config: &SurrealConfig, sdl: &str) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(config.branch_id.as_bytes());
        hasher.update(b"\x00");
        hasher.update(config.connector_version.as_bytes());
        hasher.update(b"\x00");
        hasher.update(config.namespace.as_bytes());
        hasher.update(b"\x00");
        hasher.update(config.database.as_bytes());
        hasher.update(b"\x00");
        hasher.update(config.tenant_field.as_bytes());
        hasher.update(b"\x00");
        hasher.update(&config.max_rows.to_le_bytes());
        hasher.update(&[config.max_depth]);
        hasher.update(&[u8::from(config.read_only)]);
        hasher.update(&config.max_batch_size.to_le_bytes());
        hasher.update(&config.max_in_flight.to_le_bytes());
        hasher.update(&config.max_response_bytes.to_le_bytes());
        hasher.update(sdl.as_bytes());
        hasher.update(b"\x00");

        for tbl in self.tables.values() {
            hasher.update(tbl.name.as_bytes());
            hasher.update(b"\x00");
            hasher.update(tbl.kind.as_str().as_bytes());
            hasher.update(&[u8::from(tbl.schemafull)]);
            for edge in &tbl.in_tables {
                hasher.update(b"in:");
                hasher.update(edge.as_bytes());
                hasher.update(b"\x00");
            }
            for edge in &tbl.out_tables {
                hasher.update(b"out:");
                hasher.update(edge.as_bytes());
                hasher.update(b"\x00");
            }
            for field in tbl.fields.values() {
                hasher.update(field.name.as_bytes());
                hasher.update(b":");
                hasher.update(field.field_type.canonical_tag().as_bytes());
                hasher.update(&[u8::from(field.nullable)]);
                hasher.update(b"\x00");
            }
        }
        hasher.finalize().to_hex().to_string()
    }

    fn unique_graphql_type_names(&self) -> BTreeMap<String, String> {
        let mut used = BTreeSet::new();
        let mut map = BTreeMap::new();
        for (tbl_name, tbl) in &self.tables {
            let suffix = match tbl.kind {
                SurrealTableKind::Document => "Record",
                SurrealTableKind::Relation => "Edge",
            };
            let base = format!("{}{suffix}", pascal_case(tbl_name));
            let mut candidate = base.clone();
            let mut idx = 2_usize;
            while !used.insert(candidate.clone()) {
                candidate = format!("{base}_{idx}");
                idx += 1;
            }
            map.insert(tbl_name.clone(), candidate);
        }
        map
    }
}

fn json_schema_object(properties: Map<String, Value>, required: Vec<&str>) -> Map<String, Value> {
    let mut root = Map::new();
    root.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    root.insert("type".to_owned(), Value::String("object".to_owned()));
    root.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        root.insert(
            "required".to_owned(),
            Value::Array(
                required
                    .into_iter()
                    .map(|s| Value::String(s.to_owned()))
                    .collect(),
            ),
        );
    }
    root.insert("additionalProperties".to_owned(), Value::Bool(false));
    root
}

fn table_output_schema(tbl: &SurrealTable, tenant_field: &str) -> Map<String, Value> {
    let mut props = Map::new();
    let mut req = vec!["id"];
    props.insert("id".to_owned(), json!({ "type": "string" }));
    if tbl.kind == SurrealTableKind::Relation {
        props.insert("in".to_owned(), json!({ "type": "string" }));
        props.insert("out".to_owned(), json!({ "type": "string" }));
        req.push("in");
        req.push("out");
    }
    props.insert(tenant_field.to_owned(), json!({ "type": "string" }));
    for field in tbl.fields.values() {
        props.insert(
            field.name.clone(),
            field.field_type.json_schema(field.nullable),
        );
    }
    json_schema_object(props, req)
}

fn traverse_input_schema(
    include_relation_arg: bool,
    max_depth: u8,
    max_rows: u32,
) -> Map<String, Value> {
    let mut props = Map::new();
    let mut req = Vec::new();
    if include_relation_arg {
        props.insert("relation".to_owned(), json!({ "type": "string" }));
        req.push("relation");
    }
    props.insert("startId".to_owned(), json!({ "type": "string" }));
    req.push("startId");
    props.insert("startTable".to_owned(), json!({ "type": "string" }));
    props.insert(
        "direction".to_owned(),
        json!({ "type": "string", "enum": ["OUT", "IN", "BOTH"] }),
    );
    props.insert(
        "maxDepth".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": max_depth }),
    );
    props.insert(
        "limit".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": max_rows }),
    );
    json_schema_object(props, req)
}

fn traverse_output_schema() -> Map<String, Value> {
    let mut root = Map::new();
    root.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    root.insert("type".to_owned(), Value::String("object".to_owned()));
    root.insert("additionalProperties".to_owned(), Value::Bool(true));
    root
}

fn pascal_case(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len());
    for part in ident.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() {
        "Record".to_owned()
    } else {
        out
    }
}

/// Parses a `tables.<name>` entry returned by `INFO FOR DB;` into a [`SurrealTable`].
#[must_use]
pub fn parse_table_definition(table_name: &str, raw_def: &Value) -> SurrealTable {
    match raw_def {
        Value::String(ddl) => parse_table_ddl(table_name, ddl),
        Value::Object(obj) => {
            let kind_str = obj
                .get("kind")
                .or_else(|| obj.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("NORMAL");
            let kind = if kind_str.eq_ignore_ascii_case("RELATION") {
                SurrealTableKind::Relation
            } else {
                SurrealTableKind::Document
            };
            let schemafull = obj
                .get("schemafull")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut tbl = match kind {
                SurrealTableKind::Document => SurrealTable::document(table_name),
                SurrealTableKind::Relation => SurrealTable::relation(table_name),
            };
            tbl.schemafull = schemafull;
            if let Some(arr) = obj.get("in").and_then(Value::as_array) {
                tbl.in_tables = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| is_valid_surreal_ident(s))
                    .map(ToOwned::to_owned)
                    .collect();
            }
            if let Some(arr) = obj.get("out").and_then(Value::as_array) {
                tbl.out_tables = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| is_valid_surreal_ident(s))
                    .map(ToOwned::to_owned)
                    .collect();
            }
            tbl
        }
        _ => SurrealTable::document(table_name),
    }
}

fn tokenize_ddl(ddl: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut angle_depth = 0_usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in ddl.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
            continue;
        }
        if !in_single && !in_double {
            if ch == '<' {
                angle_depth += 1;
                current.push(ch);
                continue;
            }
            if ch == '>' && angle_depth > 0 {
                angle_depth -= 1;
                current.push(ch);
                continue;
            }
            if angle_depth == 0 && (ch.is_whitespace() || matches!(ch, ';' | ',')) {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                continue;
            }
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn parse_table_ddl(table_name: &str, ddl: &str) -> SurrealTable {
    let tokens = tokenize_ddl(ddl);
    let mut kind = SurrealTableKind::Document;
    let mut schemafull = false;
    let mut in_tables = Vec::new();
    let mut out_tables = Vec::new();

    let mut i = 0_usize;
    while i < tokens.len() {
        let upper = tokens[i].to_ascii_uppercase();
        match upper.as_str() {
            "TYPE" => {
                if let Some(next) = tokens.get(i + 1)
                    && next.eq_ignore_ascii_case("RELATION")
                {
                    kind = SurrealTableKind::Relation;
                    i += 2;
                    continue;
                }
            }
            "SCHEMAFULL" => {
                schemafull = true;
            }
            "SCHEMALESS" => {
                schemafull = false;
            }
            "IN" | "FROM" if kind == SurrealTableKind::Relation => {
                i += 1;
                while i < tokens.len() && !is_table_clause_stop(&tokens[i]) {
                    collect_pipe_idents(&tokens[i], &mut in_tables);
                    i += 1;
                }
                continue;
            }
            "OUT" | "TO" if kind == SurrealTableKind::Relation => {
                i += 1;
                while i < tokens.len() && !is_table_clause_stop(&tokens[i]) {
                    collect_pipe_idents(&tokens[i], &mut out_tables);
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    let mut tbl = match kind {
        SurrealTableKind::Document => SurrealTable::document(table_name),
        SurrealTableKind::Relation => SurrealTable::relation(table_name),
    };
    tbl.schemafull = schemafull;
    tbl.in_tables = in_tables;
    tbl.out_tables = out_tables;
    tbl
}

fn is_table_clause_stop(tok: &str) -> bool {
    matches!(
        tok.to_ascii_uppercase().as_str(),
        "IN" | "FROM"
            | "OUT"
            | "TO"
            | "ENFORCED"
            | "SCHEMAFULL"
            | "SCHEMALESS"
            | "PERMISSIONS"
            | "COMMENT"
            | "CHANGEFEED"
            | "AS"
            | "DROP"
    )
}

fn collect_pipe_idents(token: &str, dest: &mut Vec<String>) {
    for part in token.split('|') {
        let clean = part.trim().trim_matches('`');
        if is_valid_surreal_ident(clean) && !dest.iter().any(|existing| existing == clean) {
            dest.push(clean.to_owned());
        }
    }
}

fn populate_table_fields(tbl: &mut SurrealTable, info_table: &Value) {
    let Some(fields_obj) = info_table.get("fields").and_then(Value::as_object) else {
        return;
    };
    for (raw_field_name, raw_def) in fields_obj {
        // Skip nested element paths like `tags[*]` or `meta.key` for flat SDL field definitions,
        // keeping the top-level field if valid.
        if !is_valid_surreal_ident(raw_field_name) {
            continue;
        }
        let (field_type, nullable) = match raw_def {
            Value::String(ddl) => parse_field_type_from_ddl(ddl),
            Value::Object(obj) => {
                let ty_str = obj.get("type").and_then(Value::as_str).unwrap_or("any");
                parse_surreal_type_expr(ty_str)
            }
            _ => (SurrealFieldType::Json, true),
        };

        if let SurrealFieldType::Record(ref targets) = field_type {
            if raw_field_name == "in" {
                for t in targets {
                    if !tbl.in_tables.iter().any(|e| e == t) {
                        tbl.in_tables.push(t.clone());
                    }
                }
            } else if raw_field_name == "out" {
                for t in targets {
                    if !tbl.out_tables.iter().any(|e| e == t) {
                        tbl.out_tables.push(t.clone());
                    }
                }
            }
        }

        tbl.fields.insert(
            raw_field_name.clone(),
            SurrealField {
                name: raw_field_name.clone(),
                field_type,
                nullable,
            },
        );
    }
}

fn parse_field_type_from_ddl(ddl: &str) -> (SurrealFieldType, bool) {
    let tokens = tokenize_ddl(ddl);
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.eq_ignore_ascii_case("TYPE")
            && let Some(type_tok) = tokens.get(idx + 1)
        {
            return parse_surreal_type_expr(type_tok);
        }
    }
    (SurrealFieldType::Json, true)
}

/// Parses a SurrealDB type expression (e.g., `string`, `option<int>`, `array<string>`,
/// `record<person | org>`) into `(`[`SurrealFieldType`]`, nullable)`.
#[must_use]
pub fn parse_surreal_type_expr(raw: &str) -> (SurrealFieldType, bool) {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(inner) = strip_generic(&lower, trimmed, "option") {
        let (ty, _) = parse_surreal_type_expr(inner);
        return (ty, true);
    }
    if let Some(inner) =
        strip_generic(&lower, trimmed, "array").or_else(|| strip_generic(&lower, trimmed, "set"))
    {
        let (elem_ty, _) = parse_surreal_type_expr(inner);
        return (SurrealFieldType::Array(Box::new(elem_ty)), false);
    }
    if let Some(inner) = strip_generic(&lower, trimmed, "record") {
        let mut targets = Vec::new();
        for part in inner.split('|') {
            collect_pipe_idents(part, &mut targets);
        }
        return (SurrealFieldType::Record(targets), false);
    }
    let ty = match lower.as_str() {
        "string" | "uuid" | "datetime" | "duration" => SurrealFieldType::String,
        "int" => SurrealFieldType::Int,
        "float" | "decimal" | "number" => SurrealFieldType::Float,
        "bool" => SurrealFieldType::Bool,
        "array" | "set" => SurrealFieldType::Array(Box::new(SurrealFieldType::Json)),
        "record" => SurrealFieldType::Record(Vec::new()),
        _ => SurrealFieldType::Json,
    };
    (ty, false)
}

fn strip_generic<'a>(lower: &str, original: &'a str, wrapper: &str) -> Option<&'a str> {
    let prefix = format!("{wrapper}<");
    if lower.starts_with(&prefix) && original.ends_with('>') && original.len() > prefix.len() + 1 {
        Some(&original[prefix.len()..original.len() - 1])
    } else {
        None
    }
}
