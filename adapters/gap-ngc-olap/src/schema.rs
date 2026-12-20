//! GAP GraphQL SDL, `OperationDescriptor`, and deterministic BLAKE3 schema digest builder
//! for `gap-ngc-olap` (`DATA-002`, `DATA-005`, `DATA-006`).

use std::collections::HashMap;
use std::fmt::Write as _;

use gap_proto::ngc::v1::{OpKind, OperationDescriptor, PaginationKind, SideEffectHint};

use crate::config::{OlapConfig, OlapTableSpec};

/// Builds canonical GAP GraphQL SDL exposing read operations (with homogeneous columnar-compatible
/// row types) and opt-in `@sideEffect(IRREVERSIBLE)` append-only insert mutations (`DATA-005`, `DATA-006`).
#[must_use]
pub fn build_olap_sdl(config: &OlapConfig) -> String {
    let mut sdl = String::new();
    let _ = writeln!(sdl, "\"OLAP branch schema for `{}`\"", config.branch_id);

    for table in &config.tables {
        let type_name = pascal_case(&table.name);
        let _ = writeln!(sdl, "type {type_name} {{");
        for col in &table.columns {
            let suffix = if col.nullable { "" } else { "!" };
            let pii_dir = if col.pii { " @pii" } else { "" };
            let _ = writeln!(
                sdl,
                "  {}: {}{}{pii_dir}",
                col.name,
                col.scalar_type.graphql_type(),
                suffix
            );
        }
        let _ = writeln!(sdl, "}}");

        if !config.read_only
            && config.allow_append_insert
            && config.writable_tables.contains(&table.name)
        {
            let _ = writeln!(sdl, "input {type_name}AppendInput {{");
            for col in &table.columns {
                if col.name == table.tenant_column && !table.global_small_lookup {
                    continue;
                }
                let suffix = if col.nullable { "" } else { "!" };
                let _ = writeln!(
                    sdl,
                    "  {}: {}{suffix}",
                    col.name,
                    col.scalar_type.graphql_type()
                );
            }
            let _ = writeln!(sdl, "}}");
            let _ = writeln!(
                sdl,
                "type {type_name}AppendResult {{ insertedRows: Int! table: String! }}"
            );
        }
    }

    let _ = writeln!(sdl, "type Query {{");
    for table in &config.tables {
        let type_name = pascal_case(&table.name);
        let op_name = read_op_name(table);
        let pk_hint = if table.partition_keys.is_empty() {
            String::new()
        } else {
            format!(" [partition keys: {}]", table.partition_keys.join(", "))
        };
        let desc = escape_graphql_string(
            table
                .description
                .as_deref()
                .unwrap_or("Read analytical table rows"),
        );
        let pk_hint_escaped = escape_graphql_string(&pk_hint);
        let _ = writeln!(sdl, "  \"{desc}{pk_hint_escaped}\"");
        let _ = writeln!(
            sdl,
            "  {op_name}(where: JSON, columns: [String!], limit: Int): [{type_name}!]! @cost(weight: 10)"
        );
    }
    let _ = writeln!(sdl, "}}");

    let has_writable =
        !config.read_only && config.allow_append_insert && !config.writable_tables.is_empty();
    if has_writable {
        let _ = writeln!(sdl, "type Mutation {{");
        for table in &config.tables {
            if config.writable_tables.contains(&table.name) {
                let type_name = pascal_case(&table.name);
                let mut_name = insert_op_name(table);
                let _ = writeln!(
                    sdl,
                    "  \"Batched append-only INSERT into `{}` (max {} rows).\" {mut_name}(rows: [{type_name}AppendInput!]!): {type_name}AppendResult! @sideEffect(level: IRREVERSIBLE)",
                    table.name, config.max_insert_batch_rows
                );
            }
        }
        let _ = writeln!(sdl, "}}");
    }

    sdl
}

/// Builds `OperationDescriptor` entries matching [`build_olap_sdl`].
#[must_use]
pub fn build_operation_descriptors(config: &OlapConfig) -> Vec<OperationDescriptor> {
    let mut ops = Vec::with_capacity(config.tables.len() * 2);
    for table in &config.tables {
        let mut read_annotations = HashMap::new();
        read_annotations.insert("olap_table".to_owned(), table.name.clone());
        read_annotations.insert(
            "olap_partition_keys".to_owned(),
            table.partition_keys.join(","),
        );
        read_annotations.insert(
            "custom_protocol".to_owned(),
            crate::OLAP_CUSTOM_PROTOCOL_NAME.to_owned(),
        );

        ops.push(OperationDescriptor {
            name: read_op_name(table),
            kind: OpKind::Query as i32,
            description: table
                .description
                .clone()
                .unwrap_or_else(|| format!("Analytical query on table `{}`", table.name)),
            input_schema: None,
            output_schema: None,
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 10,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: table.partition_keys.clone(),
            annotations: read_annotations,
        });

        if !config.read_only
            && config.allow_append_insert
            && config.writable_tables.contains(&table.name)
        {
            let mut mut_annotations = HashMap::new();
            mut_annotations.insert("olap_table".to_owned(), table.name.clone());
            mut_annotations.insert("olap_append_only".to_owned(), "true".to_owned());
            ops.push(OperationDescriptor {
                name: insert_op_name(table),
                kind: OpKind::Mutation as i32,
                description: format!("Batched append-only INSERT into `{}`", table.name),
                input_schema: None,
                output_schema: None,
                side_effect_hint: SideEffectHint::SeIrreversible as i32,
                idempotent_hint: false,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 25,
                pagination: PaginationKind::PaginationNone as i32,
                key_fields: Vec::new(),
                annotations: mut_annotations,
            });
        }
    }
    ops
}

/// Computes deterministic BLAKE3 schema digest covering tables, read_only/append flags, and SDL.
#[must_use]
pub fn compute_spec_hash(config: &OlapConfig, sdl: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(config.branch_id.as_bytes());
    hasher.update(b"|");
    hasher.update(config.database.as_bytes());
    hasher.update(b"|");
    hasher.update(&[
        u8::from(config.read_only),
        u8::from(config.allow_append_insert),
    ]);
    hasher.update(b"|");
    hasher.update(sdl.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Canonical read operation name (`query_<table_name>`).
#[must_use]
pub fn read_op_name(table: &OlapTableSpec) -> String {
    format!("query_{}", table.name)
}

/// Canonical append-only insert operation name (`insert_<table_name>`).
#[must_use]
pub fn insert_op_name(table: &OlapTableSpec) -> String {
    format!("insert_{}", table.name)
}

fn escape_graphql_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn pascal_case(raw: &str) -> String {
    raw.split('_')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut out = first.to_uppercase().to_string();
                    out.push_str(chars.as_str());
                    out
                }
                None => String::new(),
            }
        })
        .collect()
}
