//! SQL statement guard, partition-key enforcement, tenant injection, and parameterized
//! ClickHouse HTTP query builder (`DATA-002`, `DATA-003`, `DATA-004`, `DATA-006`, `ADR-039`).

use std::collections::{BTreeMap, BTreeSet};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use serde_json::{Map, Value};

use crate::config::{
    OlapColumnSpec, OlapConfig, OlapScalarType, OlapTableSpec, validate_olap_ident,
};
use crate::error::partition_key_required_error;

/// Keywords unconditionally forbidden in ANY OLAP statement (`DATA-006`, `ADR-039`, `INV-11`).
const BANNED_SQL_KEYWORDS: &[&str] = &[
    "ALTER", "UPDATE", "DELETE", "DROP", "TRUNCATE", "CREATE", "RENAME", "OPTIMIZE", "SYSTEM",
    "ATTACH", "DETACH", "GRANT", "REVOKE", "KILL", "EXCHANGE", "MOVE", "REPLACE",
];

/// Tokenizes unquoted SQL keywords while skipping comments (`--`, `/* */`) and string literals,
/// rejecting multi-statement semicolons (`;`) and all banned DDL/mutation statements (`DATA-006`).
///
/// # Errors
///
/// Returns `PermissionDenied` or `InvalidArgument` if comments/strings are unterminated,
/// semicolons appear inside statement text, or a forbidden keyword is detected.
pub fn enforce_unconditional_sql_ban(sql: &str, allow_insert: bool) -> NgcResult<()> {
    let bytes = sql.as_bytes();
    let mut i = 0_usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        // Skip whitespace.
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Single-line comment `-- ...`
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */` (reject unterminated comments).
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "unterminated SQL comment rejected (DATA-006)",
                ));
            }
            continue;
        }
        // Single-quoted or double-quoted strings / backtick identifiers.
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    if i < bytes.len() && bytes[i] == quote {
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "unterminated SQL literal rejected (DATA-006)",
                ));
            }
            continue;
        }
        // Unconditional ban on multi-statement semicolons (`;`).
        if b == b';' {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "multi-statement SQL semicolons are forbidden on OLAP branches (DATA-006)",
            ));
        }
        // Collect identifier/keyword tokens.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if let Ok(word) = std::str::from_utf8(&bytes[start..i]) {
                tokens.push(word.to_ascii_uppercase());
            }
            continue;
        }
        i += 1;
    }

    for tok in &tokens {
        if BANNED_SQL_KEYWORDS.contains(&tok.as_str()) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                format!(
                    "SQL keyword `{tok}` is unconditionally banned on OLAP branches (DATA-006)"
                ),
            ));
        }
        if tok == "INSERT" && !allow_insert {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "INSERT is disabled while OLAP branch read_only = true or allow_append_insert = false (DATA-002, DATA-006)",
            ));
        }
    }
    Ok(())
}

/// Compiled read query ready for execution via ClickHouse HTTP (`DATA-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledOlapRead {
    /// Parameterized SQL text containing `{param:Type}` placeholders (no inline user values).
    pub sql: String,
    /// Query parameters sent via `param_<key>=<val>` URL parameters.
    pub params: BTreeMap<String, String>,
    /// Ordered projected column names returned by this query (`DATA-005`).
    pub projected_columns: Vec<String>,
}

/// Compiled batched append-only `INSERT ... FORMAT JSONEachRow` payload (`DATA-006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledOlapInsert {
    /// Target table name.
    pub table: String,
    /// `INSERT INTO <db>.<table> (<cols>) FORMAT JSONEachRow\n<ndjson_body>` payload.
    pub body: String,
    /// Row count accepted for this batch.
    pub row_count: usize,
}

#[derive(Debug, Clone)]
enum CompiledPred {
    Eq {
        col: String,
        scalar_type: OlapScalarType,
        val: String,
    },
    InList {
        col: String,
        scalar_type: OlapScalarType,
        encoded_array: String,
    },
    Range {
        col: String,
        scalar_type: OlapScalarType,
        low: String,
        low_inclusive: bool,
        high: String,
        high_inclusive: bool,
    },
}

/// Finds a configured table by name or returns `NotFound`.
pub(crate) fn find_table<'a>(
    config: &'a OlapConfig,
    table_name: &str,
) -> NgcResult<&'a OlapTableSpec> {
    config
        .tables
        .iter()
        .find(|t| t.name == table_name)
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown OLAP table `{table_name}`"),
            )
        })
}

fn find_col<'a>(table: &'a OlapTableSpec, col_name: &str) -> NgcResult<&'a OlapColumnSpec> {
    table
        .columns
        .iter()
        .find(|c| c.name == col_name)
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "column `{col_name}` is not allow-listed on OLAP table `{}`",
                    table.name
                ),
            )
        })
}

fn require_tenant_id(scope: &CallScope, table: &OlapTableSpec) -> NgcResult<Option<String>> {
    if table.global_small_lookup {
        return Ok(None);
    }
    let tenant = scope.tenant_id.trim();
    if tenant.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!(
                "non-empty CallScope.tenant_id is required to query `{}` (DATA-004, INV-09)",
                table.name
            ),
        ));
    }
    Ok(Some(tenant.to_owned()))
}

fn is_valid_iso_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !(b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let Ok(month) = raw[5..7].parse::<u8>() else {
        return false;
    };
    let Ok(day) = raw[8..10].parse::<u8>() else {
        return false;
    };
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_valid_iso_datetime(raw: &str) -> bool {
    if !raw.is_ascii() {
        return false;
    }
    let b = raw.as_bytes();
    if b.len() < 19 || !is_valid_iso_date(&raw[..10]) {
        return false;
    }
    if !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return false;
    }
    if !(b[11..13].iter().all(u8::is_ascii_digit)
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[17..19].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let (Ok(hh), Ok(mm), Ok(ss)) = (
        raw[11..13].parse::<u8>(),
        raw[14..16].parse::<u8>(),
        raw[17..19].parse::<u8>(),
    ) else {
        return false;
    };
    if hh > 23 || mm > 59 || ss > 60 {
        return false;
    }
    raw[19..]
        .bytes()
        .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'Z' | b'z' | b'+' | b'-' | b':'))
}

pub(crate) fn parse_exact_json_i64(val: &Value) -> Option<i64> {
    let Value::Number(n) = val else {
        return None;
    };
    if let Some(i) = n.as_i64() {
        return Some(i);
    }
    // `prost_struct_to_json_map` decodes protobuf Struct numbers as IEEE-754 f64 (e.g., `12.0`).
    n.as_f64()
        .filter(|f| {
            f.is_finite()
                && f.fract() == 0.0
                && (-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(f)
        })
        .and_then(|f| format!("{f:.0}").parse::<i64>().ok())
}

fn encode_param_scalar(val: &Value, scalar_type: OlapScalarType) -> NgcResult<String> {
    match scalar_type {
        OlapScalarType::String => match val {
            Value::String(s) => Ok(s.clone()),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected string scalar filter value",
            )),
        },
        OlapScalarType::Date => match val {
            Value::String(s) if is_valid_iso_date(s) => Ok(s.clone()),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected ISO-8601 YYYY-MM-DD Date scalar value",
            )),
        },
        OlapScalarType::DateTime => match val {
            Value::String(s) if is_valid_iso_datetime(s) => Ok(s.clone()),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected ISO-8601 DateTime scalar value",
            )),
        },
        OlapScalarType::Int64 => match parse_exact_json_i64(val) {
            Some(i) => Ok(i.to_string()),
            None => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected integer scalar filter value",
            )),
        },
        OlapScalarType::Float64 => match val {
            Value::Number(n) if n.as_f64().is_some_and(f64::is_finite) => Ok(n.to_string()),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected finite numeric scalar filter value",
            )),
        },
        OlapScalarType::Bool => match val {
            Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected boolean scalar filter value",
            )),
        },
        OlapScalarType::Json => serde_json::to_string(val).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "failed encoding JSON scalar parameter",
            )
        }),
    }
}

fn encode_clickhouse_array_param(
    items: &[Value],
    scalar_type: OlapScalarType,
) -> NgcResult<String> {
    if items.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "OLAP `in` filter array must be non-empty",
        ));
    }
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let s = encode_param_scalar(item, scalar_type)?;
        match scalar_type {
            OlapScalarType::String
            | OlapScalarType::Date
            | OlapScalarType::DateTime
            | OlapScalarType::Json => {
                let escaped = s.replace('\\', "\\\\").replace('\'', "\\'");
                parts.push(format!("'{escaped}'"));
            }
            _ => parts.push(s),
        }
    }
    Ok(format!("[{}]", parts.join(",")))
}

fn parse_where_predicates(
    table: &OlapTableSpec,
    where_val: Option<&Value>,
) -> NgcResult<Vec<CompiledPred>> {
    let Some(val) = where_val else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(obj) = val.as_object() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "`where` filter must be a JSON object",
        ));
    };

    let mut preds = Vec::new();
    for (col_name, raw_cond) in obj {
        if !table.global_small_lookup && col_name == &table.tenant_column {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                format!(
                    "caller cannot override tenant column `{}` directly (INV-09)",
                    table.tenant_column
                ),
            ));
        }
        let col = find_col(table, col_name)?;
        match raw_cond {
            Value::Object(ops) => {
                if let Some(eq_val) = ops.get("eq") {
                    if eq_val.is_null() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("filter `{col_name}.eq` must not be null"),
                        ));
                    }
                    preds.push(CompiledPred::Eq {
                        col: col.name.clone(),
                        scalar_type: col.scalar_type,
                        val: encode_param_scalar(eq_val, col.scalar_type)?,
                    });
                } else if let Some(in_val) = ops.get("in") {
                    let Some(arr) = in_val.as_array() else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("filter `{col_name}.in` must be a non-empty array"),
                        ));
                    };
                    preds.push(CompiledPred::InList {
                        col: col.name.clone(),
                        scalar_type: col.scalar_type,
                        encoded_array: encode_clickhouse_array_param(arr, col.scalar_type)?,
                    });
                } else if let Some(between_val) = ops.get("between") {
                    let Some(arr) = between_val.as_array() else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("filter `{col_name}.between` must be [low, high]"),
                        ));
                    };
                    if arr.len() != 2 {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("filter `{col_name}.between` requires exactly 2 bounds"),
                        ));
                    }
                    preds.push(CompiledPred::Range {
                        col: col.name.clone(),
                        scalar_type: col.scalar_type,
                        low: encode_param_scalar(&arr[0], col.scalar_type)?,
                        low_inclusive: true,
                        high: encode_param_scalar(&arr[1], col.scalar_type)?,
                        high_inclusive: true,
                    });
                } else {
                    let low_opt = ops
                        .get("gte")
                        .map(|v| (v, true))
                        .or_else(|| ops.get("gt").map(|v| (v, false)));
                    let high_opt = ops
                        .get("lte")
                        .map(|v| (v, true))
                        .or_else(|| ops.get("lt").map(|v| (v, false)));
                    match (low_opt, high_opt) {
                        (Some((lo, lo_inc)), Some((hi, hi_inc))) => {
                            preds.push(CompiledPred::Range {
                                col: col.name.clone(),
                                scalar_type: col.scalar_type,
                                low: encode_param_scalar(lo, col.scalar_type)?,
                                low_inclusive: lo_inc,
                                high: encode_param_scalar(hi, col.scalar_type)?,
                                high_inclusive: hi_inc,
                            });
                        }
                        _ => {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                format!(
                                    "filter on `{col_name}` must specify eq, in, between, or a bounded gte/gt + lte/lt range"
                                ),
                            ));
                        }
                    }
                }
            }
            scalar if !scalar.is_null() => {
                preds.push(CompiledPred::Eq {
                    col: col.name.clone(),
                    scalar_type: col.scalar_type,
                    val: encode_param_scalar(scalar, col.scalar_type)?,
                });
            }
            _ => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("filter value for `{col_name}` must be non-null"),
                ));
            }
        }
    }
    Ok(preds)
}

fn check_partition_keys_satisfied(table: &OlapTableSpec, preds: &[CompiledPred]) -> NgcResult<()> {
    if table.partition_keys.is_empty() {
        return Ok(());
    }
    let covered: BTreeSet<&str> = preds
        .iter()
        .map(|p| match p {
            CompiledPred::Eq { col, .. }
            | CompiledPred::InList { col, .. }
            | CompiledPred::Range { col, .. } => col.as_str(),
        })
        .collect();
    if table
        .partition_keys
        .iter()
        .any(|pk| covered.contains(pk.as_str()))
    {
        return Ok(());
    }
    Err(partition_key_required_error(
        &table.name,
        &table.partition_keys,
    ))
}

fn compile_select_columns(
    table: &OlapTableSpec,
    requested: Option<&[String]>,
) -> NgcResult<Vec<String>> {
    match requested {
        None | Some([]) => Ok(table.columns.iter().map(|c| c.name.clone()).collect()),
        Some(cols) => {
            let mut out = Vec::with_capacity(cols.len());
            let mut seen = BTreeSet::new();
            for col in cols {
                let spec = find_col(table, col)?;
                if seen.insert(spec.name.as_str()) {
                    out.push(spec.name.clone());
                }
            }
            Ok(out)
        }
    }
}

/// Compiles a parameterized read query for `table_name` enforcing partition keys (`DATA-003`),
/// mandatory tenant isolation (`DATA-004`, `INV-09`), and row limits (`DATA-002`).
pub fn compile_read_query(
    config: &OlapConfig,
    table_name: &str,
    where_val: Option<&Value>,
    requested_columns: Option<&[String]>,
    limit: Option<usize>,
    scope: &CallScope,
) -> NgcResult<CompiledOlapRead> {
    let table = find_table(config, table_name)?;
    let tenant_opt = require_tenant_id(scope, table)?;
    let preds = parse_where_predicates(table, where_val)?;
    check_partition_keys_satisfied(table, &preds)?;

    let projected = compile_select_columns(table, requested_columns)?;
    let effective_limit = limit
        .unwrap_or(config.max_result_rows)
        .min(config.max_result_rows)
        .max(1);

    let db = table.database.as_deref().unwrap_or(&config.database);
    validate_olap_ident(db, "database")
        .map_err(|e| NgcErrorInfo::new(NgcErrorCode::Internal, e.to_string()))?;
    let mut params = BTreeMap::new();
    let mut clauses = Vec::new();
    if let Some(tenant_id) = tenant_opt {
        clauses.push(format!("`{}` = {{tenant_id:String}}", table.tenant_column));
        params.insert("tenant_id".to_owned(), tenant_id);
    }

    let mut pidx = 0_usize;
    for pred in &preds {
        match pred {
            CompiledPred::Eq {
                col,
                scalar_type,
                val,
            } => {
                let pname = format!("p{pidx}");
                pidx += 1;
                clauses.push(format!(
                    "`{col}` = {{{pname}:{}}}",
                    scalar_type.clickhouse_param_type()
                ));
                params.insert(pname, val.clone());
            }
            CompiledPred::InList {
                col,
                scalar_type,
                encoded_array,
            } => {
                let pname = format!("p{pidx}");
                pidx += 1;
                clauses.push(format!(
                    "`{col}` IN {{{pname}:Array({})}}",
                    scalar_type.clickhouse_param_type()
                ));
                params.insert(pname, encoded_array.clone());
            }
            CompiledPred::Range {
                col,
                scalar_type,
                low,
                low_inclusive,
                high,
                high_inclusive,
            } => {
                let plo = format!("p{pidx}");
                pidx += 1;
                let phi = format!("p{pidx}");
                pidx += 1;
                let lop = if *low_inclusive { ">=" } else { ">" };
                let hop = if *high_inclusive { "<=" } else { "<" };
                let pty = scalar_type.clickhouse_param_type();
                clauses.push(format!(
                    "(`{col}` {lop} {{{plo}:{pty}}} AND `{col}` {hop} {{{phi}:{pty}}})"
                ));
                params.insert(plo, low.clone());
                params.insert(phi, high.clone());
            }
        }
    }

    let select_list = projected
        .iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    params.insert("limit".to_owned(), effective_limit.to_string());

    let sql = format!(
        "SELECT {select_list} FROM `{db}`.`{}`{where_sql} LIMIT {{limit:UInt64}} FORMAT JSON",
        table.name
    );
    enforce_unconditional_sql_ban(&sql, false)?;

    Ok(CompiledOlapRead {
        sql,
        params,
        projected_columns: projected,
    })
}

/// Compiles a batched `foreach` query using `IN {ids:Array(...)}` (`INV-18`, `DATA-004`).
#[allow(clippy::too_many_arguments)]
pub fn compile_foreach_read(
    config: &OlapConfig,
    table_name: &str,
    key_column: &str,
    key_values: &[Value],
    where_val: Option<&Value>,
    requested_columns: Option<&[String]>,
    limit: Option<usize>,
    scope: &CallScope,
) -> NgcResult<CompiledOlapRead> {
    let table = find_table(config, table_name)?;
    let key_col = find_col(table, key_column)?;
    let tenant_opt = require_tenant_id(scope, table)?;
    let preds = parse_where_predicates(table, where_val)?;

    // Check partition keys across both `where` predicates and the `foreach` key column itself!
    let mut covered: BTreeSet<&str> = preds
        .iter()
        .map(|p| match p {
            CompiledPred::Eq { col, .. }
            | CompiledPred::InList { col, .. }
            | CompiledPred::Range { col, .. } => col.as_str(),
        })
        .collect();
    if !key_values.is_empty() {
        covered.insert(key_col.name.as_str());
    }
    if !table.partition_keys.is_empty()
        && !table
            .partition_keys
            .iter()
            .any(|pk| covered.contains(pk.as_str()))
    {
        return Err(partition_key_required_error(
            &table.name,
            &table.partition_keys,
        ));
    }

    let mut projected = compile_select_columns(table, requested_columns)?;
    if !projected.iter().any(|c| c == &key_col.name) {
        projected.push(key_col.name.clone());
    }
    let effective_limit = limit
        .unwrap_or(config.max_result_rows)
        .min(config.max_result_rows)
        .max(1);
    let db = table.database.as_deref().unwrap_or(&config.database);
    let mut params = BTreeMap::new();
    let mut clauses = Vec::new();
    if let Some(tenant_id) = tenant_opt {
        clauses.push(format!("`{}` = {{tenant_id:String}}", table.tenant_column));
        params.insert("tenant_id".to_owned(), tenant_id);
    }
    clauses.push(format!(
        "`{}` IN {{ids:Array({})}}",
        key_col.name,
        key_col.scalar_type.clickhouse_param_type()
    ));
    params.insert(
        "ids".to_owned(),
        encode_clickhouse_array_param(key_values, key_col.scalar_type)?,
    );

    let mut pidx = 0_usize;
    for pred in &preds {
        match pred {
            CompiledPred::Eq {
                col,
                scalar_type,
                val,
            } => {
                let pname = format!("p{pidx}");
                pidx += 1;
                clauses.push(format!(
                    "`{col}` = {{{pname}:{}}}",
                    scalar_type.clickhouse_param_type()
                ));
                params.insert(pname, val.clone());
            }
            CompiledPred::InList {
                col,
                scalar_type,
                encoded_array,
            } => {
                let pname = format!("p{pidx}");
                pidx += 1;
                clauses.push(format!(
                    "`{col}` IN {{{pname}:Array({})}}",
                    scalar_type.clickhouse_param_type()
                ));
                params.insert(pname, encoded_array.clone());
            }
            CompiledPred::Range {
                col,
                scalar_type,
                low,
                low_inclusive,
                high,
                high_inclusive,
            } => {
                let plo = format!("p{pidx}");
                pidx += 1;
                let phi = format!("p{pidx}");
                pidx += 1;
                let lop = if *low_inclusive { ">=" } else { ">" };
                let hop = if *high_inclusive { "<=" } else { "<" };
                let pty = scalar_type.clickhouse_param_type();
                clauses.push(format!(
                    "(`{col}` {lop} {{{plo}:{pty}}} AND `{col}` {hop} {{{phi}:{pty}}})"
                ));
                params.insert(plo, low.clone());
                params.insert(phi, high.clone());
            }
        }
    }

    let select_list = projected
        .iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(", ");
    params.insert("limit".to_owned(), effective_limit.to_string());
    let sql = format!(
        "SELECT {select_list} FROM `{db}`.`{}` WHERE {} LIMIT {{limit:UInt64}} FORMAT JSON",
        table.name,
        clauses.join(" AND ")
    );
    enforce_unconditional_sql_ban(&sql, false)?;

    Ok(CompiledOlapRead {
        sql,
        params,
        projected_columns: projected,
    })
}

/// Compiles a batched append-only `INSERT INTO ... FORMAT JSONEachRow` payload (`DATA-006`).
///
/// Enforces `!config.read_only`, `config.allow_append_insert`, `writable_tables` membership,
/// `1..=max_insert_batch_rows`, column allow-listing, and mandatory `tenant_id` binding (`INV-09`).
pub fn compile_append_insert(
    config: &OlapConfig,
    table_name: &str,
    rows: &[Value],
    scope: &CallScope,
) -> NgcResult<CompiledOlapInsert> {
    if config.read_only || !config.allow_append_insert {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "OLAP append-only INSERT requires read_only = false and allow_append_insert = true (DATA-002, DATA-006)",
        ));
    }
    if !config.writable_tables.contains(table_name) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!("table `{table_name}` is not in writable_tables allow-list (DATA-006)"),
        ));
    }
    let table = find_table(config, table_name)?;
    if table.global_small_lookup {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!("cannot write to global_small_lookup table `{table_name}` (INV-09)"),
        ));
    }
    let tenant = scope.tenant_id.trim();
    if tenant.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "non-empty CallScope.tenant_id is required for OLAP append INSERT (INV-09)",
        ));
    }
    if rows.is_empty() || rows.len() > config.max_insert_batch_rows {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "OLAP INSERT batch size must be within 1..={} rows (got {}) (DATA-006)",
                config.max_insert_batch_rows,
                rows.len()
            ),
        ));
    }

    let mut ndjson_lines = Vec::with_capacity(rows.len());
    let mut used_cols = BTreeSet::new();
    used_cols.insert(table.tenant_column.clone());

    for (idx, row) in rows.iter().enumerate() {
        let Some(obj) = row.as_object() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("OLAP INSERT row {idx} must be a JSON object"),
            ));
        };
        let mut sanitized_obj = Map::new();
        for (k, v) in obj {
            let col = find_col(table, k)?;
            if v.is_null() {
                if !col.nullable {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!(
                            "OLAP INSERT row {idx} non-nullable column `{k}` cannot be null (DATA-006)"
                        ),
                    ));
                }
                used_cols.insert(k.clone());
                sanitized_obj.insert(k.clone(), Value::Null);
                continue;
            }
            let normalized_val = if col.scalar_type == OlapScalarType::Int64 {
                let i = parse_exact_json_i64(v).ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("OLAP INSERT row {idx} column `{k}` expected integer value"),
                    )
                })?;
                Value::Number(serde_json::Number::from(i))
            } else {
                let _ = encode_param_scalar(v, col.scalar_type)?;
                v.clone()
            };
            if k == &table.tenant_column {
                if let Some(provided) = normalized_val.as_str()
                    && provided != tenant
                {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        format!(
                            "OLAP INSERT row {idx} tenant `{provided}` does not match CallScope.tenant_id (INV-09)"
                        ),
                    ));
                } else if !normalized_val.is_string() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("OLAP INSERT row {idx} tenant column must be a string"),
                    ));
                }
            }
            used_cols.insert(k.clone());
            sanitized_obj.insert(k.clone(), normalized_val);
        }
        for pk in &table.partition_keys {
            if pk != &table.tenant_column && obj.get(pk).is_none_or(Value::is_null) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "OLAP INSERT row {idx} missing non-null partition key `{pk}` on `{table_name}` (DATA-003, DATA-006)"
                    ),
                ));
            }
        }
        sanitized_obj.insert(
            table.tenant_column.clone(),
            Value::String(tenant.to_owned()),
        );
        let line = serde_json::to_string(&Value::Object(sanitized_obj)).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "failed serializing OLAP JSONEachRow record",
            )
        })?;
        ndjson_lines.push(line);
    }

    let db = table.database.as_deref().unwrap_or(&config.database);
    let col_list = used_cols
        .iter()
        .map(|c| format!("`{c}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let header = format!(
        "INSERT INTO `{db}`.`{}` ({col_list}) FORMAT JSONEachRow",
        table.name
    );
    enforce_unconditional_sql_ban(&header, true)?;
    let body = format!("{header}\n{}\n", ndjson_lines.join("\n"));

    Ok(CompiledOlapInsert {
        table: table.name.clone(),
        body,
        row_count: rows.len(),
    })
}
