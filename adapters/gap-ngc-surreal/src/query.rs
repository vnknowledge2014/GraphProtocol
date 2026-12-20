//! Parameterized SurrealQL compiler, mandatory `tenant_id` isolation, cursor binding,
//! `foreach` batch generation, and bounded `RELATE` traversal compilation
//! (`DATA-009`, `DATA-010`, `DATA-011`, `GQL-040`, `INV-09`, `TM-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_ngc_sdk::error::{prost_struct_to_json_map_strict, prost_value_to_json_strict};
use gap_proto::ngc::v1::{Expr, PredicateOp, QueryRequest, expr};
use gap_sec::crypto::{blake3_hash, ct_eq, hex_decode, hex_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::config::{HARD_MAX_DEPTH, MAX_ROWS_CAP, SurrealConfig, validate_surreal_ident};
use crate::error::{depth_exceeded_error, forbidden_error, tenant_required_error};
use crate::schema::{SurrealSchema, SurrealTable, SurrealTableKind};

const MAX_EXPR_DEPTH: usize = 64;
const CURSOR_VERSION: u8 = 1;
const CURSOR_MAC_DOMAIN: &[u8] = b"gap-surreal-cursor-v1";

/// Default cursor lifetime (`15 min >= 10 min`, `NGC-022`).
pub const CURSOR_TTL: Duration = Duration::from_secs(15 * 60);

const RAW_QUERY_ARG_KEYS: &[&str] = &[
    "query",
    "sql",
    "surrealql",
    "raw",
    "rawQuery",
    "raw_query",
    "statement",
];

/// Direction bound for multi-hop SurrealDB `RELATE` edge traversals (`DATA-011`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TraverseDirection {
    /// Outbound edge traversal (`->`).
    Out,
    /// Inbound edge traversal (`<-`).
    In,
    /// Bidirectional edge traversal (`<->`).
    Both,
}

impl TraverseDirection {
    /// SurrealQL graph traversal operator (`->`, `<-`, or `<->`).
    #[must_use]
    pub const fn as_surreal_op(self) -> &'static str {
        match self {
            Self::Out => "->",
            Self::In => "<-",
            Self::Both => "<->",
        }
    }

    /// Parses a traversal direction from string input (`OUT`/`->`, `IN`/`<-`, `BOTH`/`<->`).
    pub fn parse(raw: &str) -> NgcResult<Self> {
        match raw.trim() {
            "->" | "OUT" | "out" | "Out" => Ok(Self::Out),
            "<-" | "IN" | "in" | "In" => Ok(Self::In),
            "<->" | "BOTH" | "both" | "Both" => Ok(Self::Both),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "invalid traversal direction: expected `->` (`OUT`), `<-` (`IN`), or `<->` (`BOTH`)",
            )),
        }
    }
}

/// Validated multi-hop `RELATE` traversal parameters (`DATA-011`, `GQL-040`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelateTraversalRequest {
    /// Allow-listed `TYPE RELATION` edge table name.
    pub relation: String,
    /// Starting record ID (bound strictly as `$p0`, never interpolated).
    pub start_id: String,
    /// Optional starting vertex table (inferred from `start_id` prefix or relation schema if omitted).
    pub start_table: Option<String>,
    /// Explicit direction bound (`->`, `<-`, `<->`).
    pub direction: TraverseDirection,
    /// Traversal hop depth (`1 <= depth <= config.max_depth <= 16`).
    pub depth: u8,
    /// Optional maximum rows returned (`<= config.max_rows <= 1_000`).
    pub limit: Option<u32>,
}

/// Strictly parameterized SurrealQL query and bound variable map (`DATA-009`, `TM-02`).
#[derive(Debug, Clone, PartialEq)]
pub struct BoundSurrealQuery {
    /// SurrealQL statement containing only validated identifiers and `$param` placeholders.
    pub sql: String,
    /// Bound JSON parameter map (`$tenant_id`, `$p0`, `$p1`, ..., `$ids`, `$p_limit`, `$p_offset`).
    pub params: BTreeMap<String, Value>,
    /// Target SurrealDB table or relation name.
    pub table: String,
    /// Effective row cap applied to the statement.
    pub effective_limit: u32,
    /// Whether the caller's requested limit exceeded `config.max_rows` and was clamped.
    pub truncated_by_cap: bool,
}

/// High-level query builder entry point for `gap-ngc-surreal` (`SurrealQuery`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SurrealQuery;

impl SurrealQuery {
    /// Validates and extracts a non-empty `tenant_id` from `scope` (`DATA-009`, `INV-09`).
    pub fn require_tenant_id(scope: &CallScope) -> NgcResult<String> {
        let tenant = scope.tenant_id.trim();
        if tenant.is_empty() {
            return Err(tenant_required_error(
                "non-empty CallScope.tenant_id is required for SurrealDB operations",
            ));
        }
        Ok(tenant.to_owned())
    }

    /// Compiles a parameterized `SELECT ... WHERE <tenant_field> = $tenant_id AND id = $p0 LIMIT $p1;`
    /// single-record lookup (`DATA-009`).
    pub fn compile_get_by_id(
        config: &SurrealConfig,
        schema: &SurrealSchema,
        table_name: &str,
        id_value: Value,
        selected_cols: &[String],
        scope: &CallScope,
    ) -> NgcResult<BoundSurrealQuery> {
        let tenant_id = Self::require_tenant_id(scope)?;
        let tbl = resolve_table_for_read(config, schema, table_name)?;
        validate_scalar_param(&id_value, "id")?;
        if id_value.is_null() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "get operation `id` must not be null",
            ));
        }
        let proj = compile_projection(tbl, selected_cols, &config.tenant_field)?;
        let mut params = BTreeMap::new();
        params.insert("tenant_id".to_owned(), Value::String(tenant_id));
        params.insert("p0".to_owned(), id_value);
        params.insert("p1".to_owned(), json!(1));

        let sql = format!(
            "SELECT {proj} FROM {} WHERE {} = $tenant_id AND id = $p0 LIMIT $p1;",
            tbl.name, config.tenant_field
        );
        Ok(BoundSurrealQuery {
            sql,
            params,
            table: tbl.name.clone(),
            effective_limit: 1,
            truncated_by_cap: false,
        })
    }

    /// Compiles a parameterized `SELECT ... FROM <tbl> WHERE <tenant_field> = $tenant_id ...`
    /// paginated list query (`DATA-009`).
    #[allow(clippy::too_many_arguments)]
    pub fn compile_list(
        config: &SurrealConfig,
        schema: &SurrealSchema,
        op_name: &str,
        table_name: &str,
        arguments: Option<&Map<String, Value>>,
        predicate: Option<&Expr>,
        order_by: &[(String, bool)],
        selected_cols: &[String],
        requested_limit: Option<u32>,
        offset: usize,
        scope: &CallScope,
    ) -> NgcResult<BoundSurrealQuery> {
        let tenant_id = Self::require_tenant_id(scope)?;
        let tbl = resolve_table_for_read(config, schema, table_name)?;
        let proj = compile_projection(tbl, selected_cols, &config.tenant_field)?;

        let mut params = BTreeMap::new();
        params.insert("tenant_id".to_owned(), Value::String(tenant_id.clone()));
        let mut param_idx = 0_usize;
        let mut where_parts = vec![format!("{} = $tenant_id", config.tenant_field)];

        if let Some(args) = arguments {
            reject_raw_query_keys(args)?;
            check_tenant_spoofing(&config.tenant_field, &tenant_id, args)?;

            if let Some(filter_val) = args.get("filter")
                && !filter_val.is_null()
            {
                let filter_map = filter_val.as_object().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "list `filter` argument must be a JSON object",
                    )
                })?;
                reject_raw_query_keys(filter_map)?;
                check_tenant_spoofing(&config.tenant_field, &tenant_id, filter_map)?;
                compile_equality_map(
                    tbl,
                    &config.tenant_field,
                    filter_map,
                    &mut param_idx,
                    &mut params,
                    &mut where_parts,
                )?;
            }

            let mut direct_filters = Map::new();
            for (k, v) in args {
                if matches!(k.as_str(), "filter" | "limit" | "cursor" | "offset") {
                    continue;
                }
                direct_filters.insert(k.clone(), v.clone());
            }
            if !direct_filters.is_empty() {
                compile_equality_map(
                    tbl,
                    &config.tenant_field,
                    &direct_filters,
                    &mut param_idx,
                    &mut params,
                    &mut where_parts,
                )?;
            }
        }

        if let Some(pred) = predicate {
            let pred_sql = compile_expr(
                tbl,
                &config.tenant_field,
                pred,
                0,
                &mut param_idx,
                &mut params,
            )?;
            where_parts.push(format!("({pred_sql})"));
        }

        let order_sql = compile_order_by(tbl, &config.tenant_field, order_by)?;

        let (effective_limit, truncated_by_cap) = match requested_limit {
            Some(0) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "query `limit` must be >= 1",
                ));
            }
            Some(lim) if lim > MAX_ROWS_CAP => {
                return Err(complexity_exceeded_error(format!(
                    "requested limit {lim} exceeds hard cap {MAX_ROWS_CAP} (GQL-040)"
                )));
            }
            Some(lim) if lim > config.max_rows => (config.max_rows, true),
            Some(lim) => (lim, false),
            None => (config.max_rows, false),
        };

        let limit_param = alloc_param_name(&mut param_idx);
        params.insert(limit_param.clone(), json!(effective_limit));

        let offset_clause = if offset > 0 {
            let offset_u64 = u64::try_from(offset).map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "page offset overflow")
            })?;
            let offset_param = alloc_param_name(&mut param_idx);
            params.insert(offset_param.clone(), json!(offset_u64));
            format!(" START ${offset_param}")
        } else {
            String::new()
        };

        let _ = op_name;
        let sql = format!(
            "SELECT {proj} FROM {} WHERE {} ORDER BY {order_sql} LIMIT ${limit_param}{offset_clause};",
            tbl.name,
            where_parts.join(" AND ")
        );
        Ok(BoundSurrealQuery {
            sql,
            params,
            table: tbl.name.clone(),
            effective_limit,
            truncated_by_cap,
        })
    }

    /// Compiles a federated `foreach` batch query strictly using
    /// `SELECT * FROM <tbl> WHERE <tenant_field> = $tenant_id AND <key> INSIDE $ids LIMIT $p_limit;`
    /// (`DATA-010`, `NGC-020`, `INV-18`).
    #[allow(clippy::too_many_arguments)]
    pub fn compile_foreach_batch(
        config: &SurrealConfig,
        schema: &SurrealSchema,
        table_name: &str,
        key_field: &str,
        key_values: Vec<Value>,
        selected_cols: &[String],
        batch_limit: usize,
        scope: &CallScope,
    ) -> NgcResult<BoundSurrealQuery> {
        let tenant_id = Self::require_tenant_id(scope)?;
        let tbl = resolve_table_for_read(config, schema, table_name)?;
        if !tbl.is_field_allowed(key_field, &config.tenant_field) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown or disallowed foreach key `{key_field}`"),
            ));
        }
        if key_values.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach batch requires at least one key value",
            ));
        }
        for (idx, val) in key_values.iter().enumerate() {
            validate_scalar_param(val, &format!("ids[{idx}]"))?;
            if val.is_null() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "foreach key values must not be null",
                ));
            }
        }

        // Preserve `*` default projection matching DATA-010; when explicit selection is requested,
        // ensure key and tenant fields are included for deterministic partitioning & verification.
        let proj = if selected_cols.is_empty() {
            "*".to_owned()
        } else {
            let mut cols = selected_cols.to_vec();
            if !cols.iter().any(|c| c == key_field) {
                cols.push(key_field.to_owned());
            }
            if !cols.iter().any(|c| c == &config.tenant_field) {
                cols.push(config.tenant_field.clone());
            }
            compile_projection(tbl, &cols, &config.tenant_field)?
        };

        let clamped_limit = u32::try_from(batch_limit.max(1))
            .unwrap_or(config.max_rows)
            .min(config.max_rows)
            .max(1);

        let mut params = BTreeMap::new();
        params.insert("tenant_id".to_owned(), Value::String(tenant_id));
        params.insert("ids".to_owned(), Value::Array(key_values));
        params.insert("p_limit".to_owned(), json!(clamped_limit));

        let sql = format!(
            "SELECT {proj} FROM {} WHERE {} = $tenant_id AND {key_field} INSIDE $ids LIMIT $p_limit;",
            tbl.name, config.tenant_field
        );
        Ok(BoundSurrealQuery {
            sql,
            params,
            table: tbl.name.clone(),
            effective_limit: clamped_limit,
            truncated_by_cap: false,
        })
    }

    /// Compiles a bounded multi-hop `RELATE` graph traversal enforcing `1 <= depth <= max_depth <= 16`,
    /// allow-listed `TYPE RELATION` edge tables, explicit direction bounds (`->`, `<-`, `<->`),
    /// mandatory `tenant_id` isolation, and row limits (`DATA-011`, `GQL-040`, `INV-09`).
    pub fn compile_relate_traversal(
        config: &SurrealConfig,
        schema: &SurrealSchema,
        req: &RelateTraversalRequest,
        scope: &CallScope,
    ) -> NgcResult<BoundSurrealQuery> {
        let tenant_id = Self::require_tenant_id(scope)?;
        if req.depth == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "traversal maxDepth must be >= 1",
            ));
        }
        if req.depth > HARD_MAX_DEPTH || req.depth > config.max_depth {
            return Err(depth_exceeded_error(format!(
                "traversal depth {} exceeds allowed maxDepth {} (hard cap {HARD_MAX_DEPTH}, GQL-040)",
                req.depth, config.max_depth
            )));
        }

        let rel_tbl = resolve_relation_for_traversal(config, schema, &req.relation)?;
        let start_id_trimmed = req.start_id.trim();
        if start_id_trimmed.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "traversal startId must not be empty",
            ));
        }

        let start_table = resolve_start_table(
            config,
            schema,
            rel_tbl,
            req.direction,
            req.start_table.as_deref(),
            start_id_trimmed,
        )?;

        let (effective_limit, truncated_by_cap) = match req.limit {
            Some(0) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "traversal limit must be >= 1",
                ));
            }
            Some(lim) if lim > MAX_ROWS_CAP => {
                return Err(complexity_exceeded_error(format!(
                    "traversal limit {lim} exceeds hard cap {MAX_ROWS_CAP} (GQL-040)"
                )));
            }
            Some(lim) if lim > config.max_rows => (config.max_rows, true),
            Some(lim) => (lim, false),
            None => (config.max_rows, false),
        };

        let dir_op = req.direction.as_surreal_op();
        let single_hop = format!(
            "{dir_op}{}[WHERE {} = $tenant_id]{dir_op}(?)[WHERE {} = $tenant_id]",
            rel_tbl.name, config.tenant_field, config.tenant_field
        );
        let mut hop_projections = Vec::with_capacity(usize::from(req.depth));
        let mut path_acc = String::new();
        for hop in 1..=req.depth {
            path_acc.push_str(&single_hop);
            hop_projections.push(format!("{path_acc} AS hop_{hop}"));
        }

        let mut params = BTreeMap::new();
        params.insert("tenant_id".to_owned(), Value::String(tenant_id));
        params.insert("p0".to_owned(), Value::String(start_id_trimmed.to_owned()));
        params.insert("p_limit".to_owned(), json!(effective_limit));

        let sql = format!(
            "SELECT id, {}, {} FROM {start_table} WHERE {} = $tenant_id AND id = $p0 LIMIT $p_limit;",
            config.tenant_field,
            hop_projections.join(", "),
            config.tenant_field
        );

        Ok(BoundSurrealQuery {
            sql,
            params,
            table: rel_tbl.name.clone(),
            effective_limit,
            truncated_by_cap,
        })
    }

    /// Compiles a single-column sampling statement for `Sketch` (`NGC-050`, `DATA-009`).
    pub fn compile_sketch_sample(
        config: &SurrealConfig,
        schema: &SurrealSchema,
        table_name: &str,
        field_path: &str,
        arguments: Option<&Map<String, Value>>,
        sample_limit: u32,
        scope: &CallScope,
    ) -> NgcResult<BoundSurrealQuery> {
        let tenant_id = Self::require_tenant_id(scope)?;
        let tbl = resolve_table_for_read(config, schema, table_name)?;
        if !tbl.is_field_allowed(field_path, &config.tenant_field) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown or disallowed sketch field `{field_path}`"),
            ));
        }
        if sample_limit == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "sketch sample_limit must be >= 1",
            ));
        }

        let mut params = BTreeMap::new();
        params.insert("tenant_id".to_owned(), Value::String(tenant_id.clone()));
        let mut param_idx = 0_usize;
        let mut where_parts = vec![format!("{} = $tenant_id", config.tenant_field)];

        if let Some(args) = arguments {
            reject_raw_query_keys(args)?;
            check_tenant_spoofing(&config.tenant_field, &tenant_id, args)?;
            let mut filtered = Map::new();
            for (k, v) in args {
                if !matches!(k.as_str(), "limit" | "cursor" | "offset") {
                    filtered.insert(k.clone(), v.clone());
                }
            }
            if !filtered.is_empty() {
                compile_equality_map(
                    tbl,
                    &config.tenant_field,
                    &filtered,
                    &mut param_idx,
                    &mut params,
                    &mut where_parts,
                )?;
            }
        }

        let limit_param = alloc_param_name(&mut param_idx);
        params.insert(limit_param.clone(), json!(sample_limit));
        let proj = if field_path == config.tenant_field {
            field_path.to_owned()
        } else {
            format!("{field_path}, {}", config.tenant_field)
        };
        let sql = format!(
            "SELECT {proj} FROM {} WHERE {} ORDER BY id ASC LIMIT ${limit_param};",
            tbl.name,
            where_parts.join(" AND ")
        );
        Ok(BoundSurrealQuery {
            sql,
            params,
            table: tbl.name.clone(),
            effective_limit: sample_limit,
            truncated_by_cap: false,
        })
    }

    /// Compiles a strictly parameterized mutation (`CREATE`, `UPDATE`, `DELETE`, `RELATE`) with
    /// mandatory `tenant_id` enforcement (`DATA-009`, `INV-09`).
    pub fn compile_mutation(
        config: &SurrealConfig,
        schema: &SurrealSchema,
        operation: &str,
        arguments: &Map<String, Value>,
        scope: &CallScope,
    ) -> NgcResult<BoundSurrealQuery> {
        let tenant_id = Self::require_tenant_id(scope)?;
        reject_raw_query_keys(arguments)?;
        check_tenant_spoofing(&config.tenant_field, &tenant_id, arguments)?;

        if let Some(table_name) = operation.strip_prefix("create_") {
            let tbl = resolve_table_for_read(config, schema, table_name)?;
            if tbl.kind != SurrealTableKind::Document {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("relation `{table_name}` must be created via `relate_{table_name}`"),
                ));
            }
            let data = arguments
                .get("data")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "create mutation requires a `data` JSON object",
                    )
                })?;
            reject_raw_query_keys(data)?;
            check_tenant_spoofing(&config.tenant_field, &tenant_id, data)?;
            let mut params = BTreeMap::new();
            params.insert("tenant_id".to_owned(), Value::String(tenant_id));
            let mut param_idx = 0_usize;
            let mut assignments = vec![format!("{} = $tenant_id", config.tenant_field)];
            for (k, v) in data {
                if k == "id" {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "mutation `data` must not override record `id`",
                    ));
                }
                if k == &config.tenant_field {
                    continue;
                }
                if !tbl.is_field_allowed(k, &config.tenant_field) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("unknown or disallowed field `{k}` on table `{}`", tbl.name),
                    ));
                }
                validate_param_value_finite(v, 0)?;
                let pname = alloc_param_name(&mut param_idx);
                params.insert(pname.clone(), v.clone());
                assignments.push(format!("{k} = ${pname}"));
            }
            let sql = format!("CREATE {} SET {};", tbl.name, assignments.join(", "));
            return Ok(BoundSurrealQuery {
                sql,
                params,
                table: tbl.name.clone(),
                effective_limit: 1,
                truncated_by_cap: false,
            });
        }

        if let Some(table_name) = operation.strip_prefix("update_") {
            let tbl = resolve_table_for_read(config, schema, table_name)?;
            if tbl.kind != SurrealTableKind::Document {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "update mutation only applies to document tables",
                ));
            }
            let id_val = arguments.get("id").ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "update mutation requires `id`",
                )
            })?;
            validate_scalar_param(id_val, "id")?;
            if id_val.is_null() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "update `id` must not be null",
                ));
            }
            let data = arguments
                .get("data")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "update mutation requires a `data` JSON object",
                    )
                })?;
            reject_raw_query_keys(data)?;
            check_tenant_spoofing(&config.tenant_field, &tenant_id, data)?;
            let mut params = BTreeMap::new();
            params.insert("tenant_id".to_owned(), Value::String(tenant_id));
            let mut param_idx = 0_usize;
            let mut assignments = Vec::new();
            for (k, v) in data {
                if k == "id" || k == &config.tenant_field {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("mutation `data` cannot modify `{k}`"),
                    ));
                }
                if !tbl.is_field_allowed(k, &config.tenant_field) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("unknown or disallowed field `{k}` on table `{}`", tbl.name),
                    ));
                }
                validate_param_value_finite(v, 0)?;
                let pname = alloc_param_name(&mut param_idx);
                params.insert(pname.clone(), v.clone());
                assignments.push(format!("{k} = ${pname}"));
            }
            if assignments.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "update `data` must specify at least one modifiable field",
                ));
            }
            let id_param = alloc_param_name(&mut param_idx);
            params.insert(id_param.clone(), id_val.clone());
            let sql = format!(
                "UPDATE {} SET {} WHERE {} = $tenant_id AND id = ${id_param};",
                tbl.name,
                assignments.join(", "),
                config.tenant_field
            );
            return Ok(BoundSurrealQuery {
                sql,
                params,
                table: tbl.name.clone(),
                effective_limit: 1,
                truncated_by_cap: false,
            });
        }

        if let Some(table_name) = operation.strip_prefix("delete_") {
            let tbl = resolve_table_for_read(config, schema, table_name)?;
            let id_val = arguments.get("id").ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "delete mutation requires `id`",
                )
            })?;
            validate_scalar_param(id_val, "id")?;
            if id_val.is_null() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "delete `id` must not be null",
                ));
            }
            let mut params = BTreeMap::new();
            params.insert("tenant_id".to_owned(), Value::String(tenant_id));
            params.insert("p0".to_owned(), id_val.clone());
            let sql = format!(
                "DELETE {} WHERE {} = $tenant_id AND id = $p0 RETURN BEFORE;",
                tbl.name, config.tenant_field
            );
            return Ok(BoundSurrealQuery {
                sql,
                params,
                table: tbl.name.clone(),
                effective_limit: 1,
                truncated_by_cap: false,
            });
        }

        if let Some(rel_name) = operation.strip_prefix("relate_") {
            let rel_tbl = resolve_relation_for_traversal(config, schema, rel_name)?;
            let in_id = arguments
                .get("inId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "relate mutation requires non-empty string `inId`",
                    )
                })?;
            let out_id = arguments
                .get("outId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "relate mutation requires non-empty string `outId`",
                    )
                })?;
            let in_table = resolve_endpoint_table(
                config,
                schema,
                &rel_tbl.in_tables,
                arguments.get("inTable").and_then(Value::as_str),
                in_id,
                "inId",
            )?;
            let out_table = resolve_endpoint_table(
                config,
                schema,
                &rel_tbl.out_tables,
                arguments.get("outTable").and_then(Value::as_str),
                out_id,
                "outId",
            )?;

            let mut params = BTreeMap::new();
            params.insert("tenant_id".to_owned(), Value::String(tenant_id.clone()));
            params.insert("p0".to_owned(), Value::String(in_id.to_owned()));
            params.insert("p1".to_owned(), Value::String(out_id.to_owned()));
            let mut param_idx = 2_usize;
            let mut assignments = vec![format!("{} = $tenant_id", config.tenant_field)];

            if let Some(data_val) = arguments.get("data")
                && !data_val.is_null()
            {
                let data = data_val.as_object().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "relate `data` must be a JSON object",
                    )
                })?;
                reject_raw_query_keys(data)?;
                check_tenant_spoofing(&config.tenant_field, &tenant_id, data)?;
                for (k, v) in data {
                    if matches!(k.as_str(), "id" | "in" | "out") {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("relate `data` cannot override `{k}`"),
                        ));
                    }
                    if k == &config.tenant_field {
                        continue;
                    }
                    if !rel_tbl.is_field_allowed(k, &config.tenant_field) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "unknown or disallowed field `{k}` on relation `{}`",
                                rel_tbl.name
                            ),
                        ));
                    }
                    validate_param_value_finite(v, 0)?;
                    let pname = alloc_param_name(&mut param_idx);
                    params.insert(pname.clone(), v.clone());
                    assignments.push(format!("{k} = ${pname}"));
                }
            }

            let sql = format!(
                "RELATE (SELECT VALUE id FROM {in_table} WHERE {} = $tenant_id AND id = $p0)->{}->(SELECT VALUE id FROM {out_table} WHERE {} = $tenant_id AND id = $p1) SET {};",
                config.tenant_field,
                rel_tbl.name,
                config.tenant_field,
                assignments.join(", ")
            );
            return Ok(BoundSurrealQuery {
                sql,
                params,
                table: rel_tbl.name.clone(),
                effective_limit: 1,
                truncated_by_cap: false,
            });
        }

        Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("unknown SurrealDB mutation operation `{operation}`"),
        ))
    }

    /// Parses [`RelateTraversalRequest`] from operation name and request arguments.
    pub fn parse_traversal_request(
        operation: &str,
        arguments: &Map<String, Value>,
    ) -> NgcResult<RelateTraversalRequest> {
        reject_raw_query_keys(arguments)?;
        let relation = if let Some(rel_suffix) = operation.strip_prefix("traverse_") {
            if let Some(arg_rel) = arguments.get("relation").and_then(Value::as_str)
                && arg_rel != rel_suffix
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "traverse_<rel> `relation` argument conflicts with operation name",
                ));
            }
            rel_suffix.to_owned()
        } else {
            arguments
                .get("relation")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "traverse operation requires non-empty `relation`",
                    )
                })?
                .to_owned()
        };

        let start_id = arguments
            .get("startId")
            .or_else(|| arguments.get("start_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "traverse operation requires non-empty `startId`",
                )
            })?
            .to_owned();

        let start_table = arguments
            .get("startTable")
            .or_else(|| arguments.get("start_table"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let direction = match arguments.get("direction").and_then(Value::as_str) {
            Some(dir_raw) => TraverseDirection::parse(dir_raw)?,
            None => match arguments.get("direction") {
                None | Some(Value::Null) => TraverseDirection::Out,
                Some(_) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "traverse `direction` must be a string (`->`, `<-`, `<->`, OUT, IN, BOTH)",
                    ));
                }
            },
        };

        let depth = match arguments
            .get("maxDepth")
            .or_else(|| arguments.get("max_depth"))
            .or_else(|| arguments.get("depth"))
        {
            None | Some(Value::Null) => 1_u8,
            Some(val) => parse_depth_u8(val)?,
        };

        let limit = match arguments.get("limit") {
            None | Some(Value::Null) => None,
            Some(val) => Some(parse_positive_u32(val, "limit")?),
        };

        Ok(RelateTraversalRequest {
            relation,
            start_id,
            start_table,
            direction,
            depth,
            limit,
        })
    }
}

fn complexity_exceeded_error(message: impl Into<String>) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_COMPLEXITY_EXCEEDED".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, message).with_details(details)
}

fn parse_depth_u8(val: &Value) -> NgcResult<u8> {
    let raw = parse_signed_int(val, "maxDepth")?;
    if raw <= 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "traversal maxDepth must be >= 1",
        ));
    }
    u8::try_from(raw).map_err(|_| {
        depth_exceeded_error(format!(
            "traversal depth {raw} exceeds hard cap {HARD_MAX_DEPTH} (GQL-040)"
        ))
    })
}

pub(crate) fn parse_positive_u32(val: &Value, field: &str) -> NgcResult<u32> {
    let raw = parse_signed_int(val, field)?;
    if raw <= 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("`{field}` must be >= 1"),
        ));
    }
    u32::try_from(raw).map_err(|_| {
        complexity_exceeded_error(format!("`{field}` exceeds supported integer range"))
    })
}

fn parse_signed_int(val: &Value, field: &str) -> NgcResult<i64> {
    if let Some(i) = val.as_i64() {
        return Ok(i);
    }
    if let Some(u) = val.as_u64() {
        return i64::try_from(u).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("`{field}` overflows i64"),
            )
        });
    }
    if let Some(f) = val.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
        && f >= (i64::MIN as f64)
        && f < 9_223_372_036_854_775_808.0
    {
        #[allow(clippy::cast_possible_truncation)]
        return Ok(f as i64);
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::InvalidArgument,
        format!("`{field}` must be an integer"),
    ))
}

fn alloc_param_name(idx: &mut usize) -> String {
    let name = format!("p{}", *idx);
    *idx += 1;
    name
}

fn validate_scalar_param(val: &Value, field: &str) -> NgcResult<()> {
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("`{field}` numeric value must be finite"),
                ));
            }
            Ok(())
        }
        Value::Array(_) | Value::Object(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("`{field}` must be a scalar value"),
        )),
    }
}

fn validate_param_value_finite(val: &Value, depth: usize) -> NgcResult<()> {
    if depth > 64 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument nesting exceeds maximum depth",
        ));
    }
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "numeric argument must be finite",
                ));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_param_value_finite(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_param_value_finite(v, depth + 1)?;
            }
            Ok(())
        }
    }
}

pub(crate) fn reject_raw_query_keys(map: &Map<String, Value>) -> NgcResult<()> {
    for key in map.keys() {
        if RAW_QUERY_ARG_KEYS
            .iter()
            .any(|banned| key.eq_ignore_ascii_case(banned))
        {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("raw query argument `{key}` is forbidden (DATA-009, TM-02)"),
            ));
        }
    }
    Ok(())
}

fn check_tenant_spoofing(
    tenant_field: &str,
    expected_tenant: &str,
    map: &Map<String, Value>,
) -> NgcResult<()> {
    if let Some(val) = map.get(tenant_field) {
        let matches = val.as_str().is_some_and(|s| s == expected_tenant);
        if !matches {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "caller cannot override tenant isolation field (INV-09)",
            ));
        }
    }
    Ok(())
}

pub(crate) fn resolve_table_for_read<'a>(
    config: &SurrealConfig,
    schema: &'a SurrealSchema,
    table_name: &str,
) -> NgcResult<&'a SurrealTable> {
    let _ = validate_surreal_ident(table_name, "table")?;
    if config.has_explicit_allowlist()
        && !config.allowed_tables.contains(table_name)
        && !config.allowed_relations.contains(table_name)
    {
        return Err(forbidden_error());
    }
    schema.table(table_name).ok_or_else(forbidden_error)
}

pub(crate) fn resolve_relation_for_traversal<'a>(
    config: &SurrealConfig,
    schema: &'a SurrealSchema,
    rel_name: &str,
) -> NgcResult<&'a SurrealTable> {
    let _ = validate_surreal_ident(rel_name, "relation")?;
    if config.has_explicit_allowlist() && !config.allowed_relations.contains(rel_name) {
        return Err(forbidden_error());
    }
    schema.relation(rel_name).ok_or_else(forbidden_error)
}

fn resolve_start_table(
    config: &SurrealConfig,
    schema: &SurrealSchema,
    rel_tbl: &SurrealTable,
    direction: TraverseDirection,
    explicit_start_table: Option<&str>,
    start_id: &str,
) -> NgcResult<String> {
    let candidate = if let Some(explicit) = explicit_start_table {
        validate_surreal_ident(explicit, "startTable")?.to_owned()
    } else if let Some((prefix, _)) = start_id.split_once(':') {
        validate_surreal_ident(prefix, "startTable")?.to_owned()
    } else {
        let schema_candidates = match direction {
            TraverseDirection::Out => &rel_tbl.in_tables,
            TraverseDirection::In => &rel_tbl.out_tables,
            TraverseDirection::Both => &rel_tbl.in_tables,
        };
        if schema_candidates.len() == 1 {
            schema_candidates[0].clone()
        } else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "startTable is required when startId does not specify a record table prefix",
            ));
        }
    };

    let tbl = resolve_table_for_read(config, schema, &candidate)?;
    match direction {
        TraverseDirection::Out if !rel_tbl.in_tables.is_empty() => {
            if !rel_tbl.in_tables.iter().any(|t| t == &tbl.name) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "startTable `{}` is not permitted as `IN` endpoint for relation `{}`",
                        tbl.name, rel_tbl.name
                    ),
                ));
            }
        }
        TraverseDirection::In if !rel_tbl.out_tables.is_empty() => {
            if !rel_tbl.out_tables.iter().any(|t| t == &tbl.name) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "startTable `{}` is not permitted as `OUT` endpoint for relation `{}`",
                        tbl.name, rel_tbl.name
                    ),
                ));
            }
        }
        TraverseDirection::Both
            if !rel_tbl.in_tables.is_empty() || !rel_tbl.out_tables.is_empty() =>
        {
            let allowed = rel_tbl.in_tables.iter().any(|t| t == &tbl.name)
                || rel_tbl.out_tables.iter().any(|t| t == &tbl.name);
            if !allowed {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "startTable `{}` is not an allowed endpoint for relation `{}`",
                        tbl.name, rel_tbl.name
                    ),
                ));
            }
        }
        _ => {}
    }

    Ok(tbl.name.clone())
}

fn resolve_endpoint_table(
    config: &SurrealConfig,
    schema: &SurrealSchema,
    allowed_endpoints: &[String],
    explicit_table: Option<&str>,
    record_id: &str,
    arg_name: &str,
) -> NgcResult<String> {
    let candidate = if let Some(explicit) = explicit_table {
        validate_surreal_ident(explicit, arg_name)?.to_owned()
    } else if let Some((prefix, _)) = record_id.split_once(':') {
        validate_surreal_ident(prefix, arg_name)?.to_owned()
    } else if allowed_endpoints.len() == 1 {
        allowed_endpoints[0].clone()
    } else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("`{arg_name}` must include `table:id` prefix or explicit table parameter"),
        ));
    };
    let tbl = resolve_table_for_read(config, schema, &candidate)?;
    if !allowed_endpoints.is_empty() && !allowed_endpoints.iter().any(|t| t == &tbl.name) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("table `{}` is not permitted for `{arg_name}`", tbl.name),
        ));
    }
    Ok(tbl.name.clone())
}

fn compile_projection(
    tbl: &SurrealTable,
    selected_cols: &[String],
    tenant_field: &str,
) -> NgcResult<String> {
    if selected_cols.is_empty() {
        return Ok("*".to_owned());
    }
    let mut seen = BTreeSet::new();
    let mut cols = Vec::with_capacity(selected_cols.len() + 1);
    for col in selected_cols {
        if !tbl.is_field_allowed(col, tenant_field) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown or disallowed selected field `{col}`"),
            ));
        }
        if seen.insert(col.as_str()) {
            cols.push(col.as_str());
        }
    }
    // Always fetch `tenant_field` so `verify_rows_tenant` fails closed even when caller selection omits it (`INV-09`).
    if seen.insert(tenant_field) {
        cols.push(tenant_field);
    }
    Ok(cols.join(", "))
}

fn compile_equality_map(
    tbl: &SurrealTable,
    tenant_field: &str,
    map: &Map<String, Value>,
    param_idx: &mut usize,
    params: &mut BTreeMap<String, Value>,
    where_parts: &mut Vec<String>,
) -> NgcResult<()> {
    for (field, val) in map {
        if field == tenant_field {
            continue;
        }
        if !tbl.is_field_allowed(field, tenant_field) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown or disallowed filter field `{field}`"),
            ));
        }
        if val.is_null() {
            where_parts.push(format!("{field} IS NULL"));
        } else {
            validate_scalar_param(val, field)?;
            let pname = alloc_param_name(param_idx);
            params.insert(pname.clone(), val.clone());
            where_parts.push(format!("{field} = ${pname}"));
        }
    }
    Ok(())
}

fn compile_order_by(
    tbl: &SurrealTable,
    tenant_field: &str,
    order_by: &[(String, bool)],
) -> NgcResult<String> {
    if order_by.is_empty() {
        return Ok("id ASC".to_owned());
    }
    let mut parts = Vec::with_capacity(order_by.len() + 1);
    let mut seen = BTreeSet::new();
    for (field, desc) in order_by {
        if !tbl.is_field_allowed(field, tenant_field) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown or disallowed order_by field `{field}`"),
            ));
        }
        if !seen.insert(field.as_str()) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("duplicate order_by field `{field}`"),
            ));
        }
        parts.push(format!("{field} {}", if *desc { "DESC" } else { "ASC" }));
    }
    if seen.insert("id") {
        parts.push("id ASC".to_owned());
    }
    Ok(parts.join(", "))
}

fn compile_expr(
    tbl: &SurrealTable,
    tenant_field: &str,
    expression: &Expr,
    depth: usize,
    param_idx: &mut usize,
    params: &mut BTreeMap<String, Value>,
) -> NgcResult<String> {
    if depth > MAX_EXPR_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "predicate nesting exceeds maximum depth",
        ));
    }
    match &expression.node {
        Some(expr::Node::And(list)) => compile_junction(
            tbl,
            tenant_field,
            &list.exprs,
            "AND",
            depth + 1,
            param_idx,
            params,
        ),
        Some(expr::Node::Or(list)) => compile_junction(
            tbl,
            tenant_field,
            &list.exprs,
            "OR",
            depth + 1,
            param_idx,
            params,
        ),
        Some(expr::Node::Not(child)) => Ok(format!(
            "NOT ({})",
            compile_expr(tbl, tenant_field, child, depth + 1, param_idx, params)?
        )),
        Some(expr::Node::Exists(path)) => {
            if !tbl.is_field_allowed(path, tenant_field) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unknown or disallowed predicate field `{path}`"),
                ));
            }
            Ok(format!("({path} IS NOT NONE AND {path} IS NOT NULL)"))
        }
        Some(expr::Node::Cmp(cmp)) => {
            if !tbl.is_field_allowed(&cmp.path, tenant_field) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unknown or disallowed predicate field `{}`", cmp.path),
                ));
            }
            let op = PredicateOp::try_from(cmp.op).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unknown predicate operator {}", cmp.op),
                )
            })?;
            let val_proto = cmp.value.as_ref().ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "comparison predicate requires a value",
                )
            })?;
            let val_json = normalize_json_number_for_field(
                prost_value_to_json_strict(val_proto, 0)?,
                tbl.fields.get(&cmp.path).map(|f| &f.field_type),
            );

            match op {
                PredicateOp::PEq => {
                    if val_json.is_null() {
                        Ok(format!("{} IS NULL", cmp.path))
                    } else {
                        validate_scalar_param(&val_json, &cmp.path)?;
                        let pname = alloc_param_name(param_idx);
                        params.insert(pname.clone(), val_json);
                        Ok(format!("{} = ${pname}", cmp.path))
                    }
                }
                PredicateOp::PNe => {
                    if val_json.is_null() {
                        Ok(format!("{} IS NOT NULL", cmp.path))
                    } else {
                        validate_scalar_param(&val_json, &cmp.path)?;
                        let pname = alloc_param_name(param_idx);
                        params.insert(pname.clone(), val_json);
                        Ok(format!("{} != ${pname}", cmp.path))
                    }
                }
                PredicateOp::PGt | PredicateOp::PGte | PredicateOp::PLt | PredicateOp::PLte => {
                    if val_json.is_null() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "range comparison predicate value must not be null",
                        ));
                    }
                    validate_scalar_param(&val_json, &cmp.path)?;
                    let sym = match op {
                        PredicateOp::PGt => ">",
                        PredicateOp::PGte => ">=",
                        PredicateOp::PLt => "<",
                        PredicateOp::PLte => "<=",
                        _ => unreachable!(),
                    };
                    let pname = alloc_param_name(param_idx);
                    params.insert(pname.clone(), val_json);
                    Ok(format!("{} {sym} ${pname}", cmp.path))
                }
                PredicateOp::PIn => {
                    let arr = val_json.as_array().ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "`IN` predicate requires an array value",
                        )
                    })?;
                    if arr.is_empty() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "`IN` predicate array must not be empty",
                        ));
                    }
                    for item in arr {
                        validate_scalar_param(item, &cmp.path)?;
                    }
                    let pname = alloc_param_name(param_idx);
                    params.insert(pname.clone(), val_json);
                    Ok(format!("{} INSIDE ${pname}", cmp.path))
                }
                PredicateOp::PContains => {
                    if val_json.is_null() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "`CONTAINS` predicate value must not be null",
                        ));
                    }
                    validate_scalar_param(&val_json, &cmp.path)?;
                    let pname = alloc_param_name(param_idx);
                    params.insert(pname.clone(), val_json);
                    Ok(format!("{} CONTAINS ${pname}", cmp.path))
                }
                PredicateOp::PStartsWith => {
                    if !val_json.is_string() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "`STARTS_WITH` predicate requires a string value",
                        ));
                    }
                    let pname = alloc_param_name(param_idx);
                    params.insert(pname.clone(), val_json);
                    Ok(format!("string::starts_with({}, ${pname})", cmp.path))
                }
                _ => Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unsupported predicate operator {op:?}"),
                )),
            }
        }
        None => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "predicate expression node cannot be empty",
        )),
    }
}

fn compile_junction(
    tbl: &SurrealTable,
    tenant_field: &str,
    exprs: &[Expr],
    kw: &str,
    depth: usize,
    param_idx: &mut usize,
    params: &mut BTreeMap<String, Value>,
) -> NgcResult<String> {
    if exprs.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("{kw} predicate list must not be empty"),
        ));
    }
    let mut rendered = Vec::with_capacity(exprs.len());
    for item in exprs {
        rendered.push(compile_expr(
            tbl,
            tenant_field,
            item,
            depth + 1,
            param_idx,
            params,
        )?);
    }
    Ok(format!("({})", rendered.join(&format!(" {kw} "))))
}

/// Strictly converts optional protobuf `Struct` arguments to a JSON map without dropping non-finite numbers.
pub fn parse_strict_args(args: Option<&prost_types::Struct>) -> NgcResult<Map<String, Value>> {
    match args {
        Some(st) => {
            let map = prost_struct_to_json_map_strict(st)?;
            Ok(normalize_json_map_numbers(map))
        }
        None => Ok(Map::new()),
    }
}

fn normalize_json_number_for_field(
    val: Value,
    field_type: Option<&crate::schema::SurrealFieldType>,
) -> Value {
    if matches!(field_type, Some(crate::schema::SurrealFieldType::Float)) {
        return val;
    }
    canonicalize_json_value(&val)
}

fn normalize_json_map_numbers(map: Map<String, Value>) -> Map<String, Value> {
    map.into_iter()
        .map(|(k, v)| (k, canonicalize_json_value(&v)))
        .collect()
}

/// Computes a deterministic query hash binding pagination cursors to `(op, args, predicate, order_by, selection)` (`NGC-022`).
#[must_use]
pub fn query_hash(request: &QueryRequest) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(request.operation.as_bytes());
    hasher.update(b"\x00");
    if let Some(ref arguments) = request.arguments {
        let mut norm = Map::new();
        for (k, v) in &arguments.fields {
            if matches!(k.as_str(), "cursor" | "offset") {
                continue;
            }
            norm.insert(k.clone(), gap_ngc_sdk::error::prost_value_to_json(v));
        }
        let val = canonicalize_json_value(&Value::Object(norm));
        hasher.update(val.to_string().as_bytes());
    }
    hasher.update(b"\x00");
    if let Some(ref pred) = request.predicate {
        hasher.update(canonical_predicate(pred).as_bytes());
    }
    hasher.update(b"\x00");
    for ob in &request.order_by {
        hasher.update(ob.path.as_bytes());
        hasher.update(&[u8::from(ob.descending)]);
        hasher.update(b"\x00");
    }
    if let Some(ref sel) = request.selection {
        let mut fields: Vec<&str> = sel.fields.iter().map(|f| f.name.as_str()).collect();
        fields.sort_unstable();
        for f in fields {
            hasher.update(f.as_bytes());
            hasher.update(b"\x00");
        }
    }
    hasher.finalize().to_hex().to_string()
}

const MAX_CANONICAL_DEPTH: usize = 32;

fn canonical_predicate(predicate: &Expr) -> String {
    canonical_predicate_depth(predicate, 0)
}

fn canonical_predicate_depth(predicate: &Expr, depth: usize) -> String {
    if depth >= MAX_CANONICAL_DEPTH {
        return "max_depth".to_owned();
    }
    match &predicate.node {
        None => "none".to_owned(),
        Some(expr::Node::Exists(path)) => format!("exists({path})"),
        Some(expr::Node::Not(child)) => {
            format!("not({})", canonical_predicate_depth(child, depth + 1))
        }
        Some(expr::Node::And(list)) => {
            let items: Vec<String> = list
                .exprs
                .iter()
                .map(|c| canonical_predicate_depth(c, depth + 1))
                .collect();
            format!("and([{}])", items.join(","))
        }
        Some(expr::Node::Or(list)) => {
            let items: Vec<String> = list
                .exprs
                .iter()
                .map(|c| canonical_predicate_depth(c, depth + 1))
                .collect();
            format!("or([{}])", items.join(","))
        }
        Some(expr::Node::Cmp(cmp)) => {
            let val_str = cmp.value.as_ref().map_or_else(
                || "none".to_owned(),
                |v| {
                    canonicalize_json_value_depth(
                        &gap_ngc_sdk::error::prost_value_to_json(v),
                        depth + 1,
                    )
                    .to_string()
                },
            );
            format!("cmp({},{},{val_str})", cmp.path, cmp.op)
        }
    }
}

/// Canonicalizes JSON values (`-0.0 == 0`, integer floats normalized, sorted object keys) for deterministic hashing (`NGC-032`, `NGC-096`).
#[must_use]
pub fn canonicalize_json_value(val: &Value) -> Value {
    canonicalize_json_value_depth(val, 0)
}

fn canonicalize_json_value_depth(val: &Value, depth: usize) -> Value {
    if depth >= MAX_CANONICAL_DEPTH {
        return Value::Null;
    }
    const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => val.clone(),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                Value::Number(i.into())
            } else if let Some(u) = num.as_u64() {
                Value::Number(u.into())
            } else if let Some(f) = num.as_f64() {
                let norm = if f == 0.0 { 0.0 } else { f };
                if norm.is_finite()
                    && norm.fract() == 0.0
                    && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&norm)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    return Value::Number((norm as i64).into());
                }
                serde_json::Number::from_f64(norm).map_or(Value::Null, Value::Number)
            } else {
                val.clone()
            }
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| canonicalize_json_value_depth(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json_value_depth(v, depth + 1)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
    }
}

/// Computes `(operation, canonical_arguments)` BLAKE3 digest matching `gap-exec::mutate::canonical_args_hash` (`NGC-032`).
#[must_use]
pub fn canonical_args_hash(operation: &str, args: &Value) -> [u8; 32] {
    let canonical = canonicalize_json_value(args);
    let serialized = canonical.to_string();
    let mut payload = Vec::with_capacity(operation.len() + 1 + serialized.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(serialized.as_bytes());
    blake3_hash(&payload)
}

#[derive(Debug, Serialize, Deserialize)]
struct CursorToken {
    v: u8,
    op: String,
    args_hash: String,
    tenant: String,
    offset: usize,
    expires_at_unix_ms: u64,
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn compute_cursor_mac(key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(CURSOR_MAC_DOMAIN.len() + 1 + payload.len());
    mac_input.extend_from_slice(CURSOR_MAC_DOMAIN);
    mac_input.push(0);
    mac_input.extend_from_slice(payload);
    *blake3::keyed_hash(key, &mac_input).as_bytes()
}

/// Encodes an authenticated, expiring, tenant- and query-bound pagination cursor (`NGC-022`).
pub fn encode_cursor(
    op: &str,
    args_hash: &str,
    tenant: &str,
    offset: usize,
    key: &[u8; 32],
) -> NgcResult<String> {
    encode_cursor_with_ttl(op, args_hash, tenant, offset, key, CURSOR_TTL)
}

/// Encodes a keyed-BLAKE3 authenticated pagination cursor with an explicit TTL (`NGC-022`).
pub fn encode_cursor_with_ttl(
    op: &str,
    args_hash: &str,
    tenant: &str,
    offset: usize,
    key: &[u8; 32],
    ttl: Duration,
) -> NgcResult<String> {
    let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
    let tok = CursorToken {
        v: CURSOR_VERSION,
        op: op.to_owned(),
        args_hash: args_hash.to_owned(),
        tenant: tenant.to_owned(),
        offset,
        expires_at_unix_ms: now_unix_ms().saturating_add(ttl_ms),
    };
    let payload_bytes = serde_json::to_vec(&tok)
        .map_err(|_| NgcErrorInfo::new(NgcErrorCode::Internal, "failed to encode cursor"))?;
    let mac = compute_cursor_mac(key, &payload_bytes);
    Ok(format!(
        "v{CURSOR_VERSION}.{}.{}",
        hex_encode(&mac),
        hex_encode(&payload_bytes)
    ))
}

/// Verifies keyed-BLAKE3 authentication BEFORE JSON parsing and validates cursor operation, query
/// hash, tenant isolation, and expiration (`NGC-022`, `INV-09`).
pub fn decode_cursor(
    expected_op: &str,
    expected_args_hash: &str,
    expected_tenant: &str,
    token: &str,
    key: &[u8; 32],
) -> NgcResult<usize> {
    let mut parts = token.split('.');
    let Some(version_tag) = parts.next() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "malformed pagination cursor",
        ));
    };
    let Some(mac_hex) = parts.next() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "malformed pagination cursor",
        ));
    };
    let Some(payload_hex) = parts.next() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "malformed pagination cursor",
        ));
    };
    if parts.next().is_some() || version_tag != format!("v{CURSOR_VERSION}") {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "unsupported pagination cursor format",
        ));
    }

    let mac_bytes = hex_decode(mac_hex).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "malformed pagination cursor MAC",
        )
    })?;
    if mac_bytes.len() != 32 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid pagination cursor MAC length",
        ));
    }
    let payload_bytes = hex_decode(payload_hex).map_err(|_| {
        NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "malformed pagination cursor")
    })?;
    let expected_mac = compute_cursor_mac(key, &payload_bytes);
    if !ct_eq(&expected_mac, &mac_bytes) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid or tampered pagination cursor (NGC-022)",
        ));
    }

    let tok: CursorToken = serde_json::from_slice(&payload_bytes).map_err(|_| {
        NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid pagination cursor")
    })?;
    if tok.v != CURSOR_VERSION {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "unsupported cursor version",
        ));
    }
    if tok.tenant != expected_tenant {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "cursor belongs to a different tenant (INV-09)",
        ));
    }
    if tok.op != expected_op || tok.args_hash != expected_args_hash {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "cursor does not match operation or query parameters",
        ));
    }
    if now_unix_ms() >= tok.expires_at_unix_ms {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "pagination cursor has expired",
        ));
    }
    Ok(tok.offset)
}
