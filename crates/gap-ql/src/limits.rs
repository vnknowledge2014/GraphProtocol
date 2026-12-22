//! Pre-resolution request body, variable, root-field, alias, selection-depth, and `traverse`
//! limits (`spec/02-gap-ql.md` §§8, 10; `GQL-040`, `GQL-042`).

use std::collections::{HashMap, HashSet};

use apollo_compiler::Name;
use apollo_compiler::ast::{self, Definition, Selection, Value};
use apollo_compiler::response::{JsonMap, JsonValue};
use gap_core::config::LimitsConfig;
use gap_core::error::{ErrorCode, GapError, GapResult};

use crate::validate::ValidatedOperation;

/// HTTP status code mandated by `spec/02-gap-ql.md` §8 when `max_request_body_bytes` is exceeded.
pub const HTTP_PAYLOAD_TOO_LARGE_STATUS: u16 = 413;

/// Hard upper bound on `TraverseInput.maxDepth` (`GQL-040`, not configurable above 16).
pub const HARD_MAX_TRAVERSE_DEPTH: u32 = 16;

/// Hard upper bound on `TraverseInput.first` (`GQL-040`).
pub const HARD_MAX_TRAVERSE_FIRST: u32 = 1_000;

/// Per-request upper bound on total fragment-expanded field selections preventing billion-laughs
/// `O(2^N)` fragment DAG expansion bombs (`GQL-041`).
pub const MAX_EXPANDED_FIELDS: u64 = 4_096;

/// Summary of static structural metrics computed for a GraphQL request document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentMetrics {
    /// Request payload length in UTF-8 bytes.
    pub body_bytes: usize,
    /// Effective variable count (`max(declared_variables, provided_variables)`).
    pub variables_count: u64,
    /// Root field selections in the target operation after fragment expansion.
    pub root_fields: u64,
    /// Field alias count (`max(ast_aliases, expanded_operation_aliases)`).
    pub aliases: u64,
    /// Maximum nested field selection depth in the target operation.
    pub selection_depth: u64,
}

/// Rejects oversized raw request bodies before any GraphQL parsing occurs (`spec/02-gap-ql.md` §8).
///
/// Transport layers map this pre-parse failure to HTTP `413 Payload Too Large`
/// ([`HTTP_PAYLOAD_TOO_LARGE_STATUS`]).
pub fn check_request_body_size(body: &[u8], limits: &LimitsConfig) -> GapResult<()> {
    let actual = body.len() as u64;
    let max = limits.max_request_body_bytes;
    if actual > max {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("request body size {actual} bytes exceeds maximum {max} bytes (HTTP 413)"),
        ));
    }
    Ok(())
}

/// Rejects incoming JSON variable maps whose entry count exceeds `limits.max_variables`
/// before GraphQL variable coercion runs (`spec/02-gap-ql.md` §8).
pub fn check_variable_map_size(variables_len: usize, limits: &LimitsConfig) -> GapResult<()> {
    let actual = variables_len as u64;
    let max = u64::from(limits.max_variables);
    if actual > max {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("variables count {actual} exceeds maximum {max}"),
        ));
    }
    Ok(())
}

fn count_ast_selections_aliases(selections: &[Selection]) -> u64 {
    let mut total = 0_u64;
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                if field.alias.is_some() {
                    total = total.saturating_add(1);
                }
                total = total.saturating_add(count_ast_selections_aliases(&field.selection_set));
            }
            Selection::InlineFragment(inline) => {
                total = total.saturating_add(count_ast_selections_aliases(&inline.selection_set));
            }
            Selection::FragmentSpread(_) => {}
        }
    }
    total
}

/// Maximum recursive nesting depth for embedded `gapql` string literals scanned during
/// pre-validation (`M20 C-03`).
const MAX_EMBEDDED_GAPQL_DEPTH: usize = 4;

#[derive(Clone, Copy)]
struct AstFragMetrics {
    expanded_fields: u64,
    expanded_aliases: u64,
    root_fields: u64,
    selection_depth: u64,
}

fn measure_ast_selections(
    selections: &[Selection],
    fragments: &HashMap<&str, &[Selection]>,
    visiting: &mut HashSet<String>,
    memo: &mut HashMap<String, AstFragMetrics>,
) -> AstFragMetrics {
    let mut expanded_fields = 0_u64;
    let mut expanded_aliases = 0_u64;
    let mut root_fields = 0_u64;
    let mut selection_depth = 0_u64;

    for sel in selections {
        match sel {
            Selection::Field(field) => {
                root_fields = root_fields.saturating_add(1);
                expanded_fields = expanded_fields.saturating_add(1);
                if field.alias.is_some() {
                    expanded_aliases = expanded_aliases.saturating_add(1);
                }
                let child = measure_ast_selections(&field.selection_set, fragments, visiting, memo);
                expanded_fields = expanded_fields.saturating_add(child.expanded_fields);
                expanded_aliases = expanded_aliases.saturating_add(child.expanded_aliases);
                selection_depth = selection_depth.max(child.selection_depth.saturating_add(1));
            }
            Selection::InlineFragment(inline) => {
                let child =
                    measure_ast_selections(&inline.selection_set, fragments, visiting, memo);
                root_fields = root_fields.saturating_add(child.root_fields);
                expanded_fields = expanded_fields.saturating_add(child.expanded_fields);
                expanded_aliases = expanded_aliases.saturating_add(child.expanded_aliases);
                selection_depth = selection_depth.max(child.selection_depth);
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str();
                if let Some(&cached) = memo.get(name) {
                    root_fields = root_fields.saturating_add(cached.root_fields);
                    // Count every spread itself as 1 unit so empty or undefined fragment DAG bombs
                    // (`...DoesNotExist`) still grow exponentially and trip MAX_EXPANDED_FIELDS.
                    expanded_fields = expanded_fields
                        .saturating_add(1)
                        .saturating_add(cached.expanded_fields);
                    expanded_aliases = expanded_aliases.saturating_add(cached.expanded_aliases);
                    selection_depth = selection_depth.max(cached.selection_depth);
                    continue;
                }
                // Break cycles with zero so downstream GraphQL validation emits the canonical
                // cycle diagnostic while non-cyclic DAG bombs remain strictly bounded in O(N).
                if !visiting.insert(name.to_owned()) {
                    expanded_fields = expanded_fields.saturating_add(1);
                    continue;
                }
                let child = if let Some(frag_sels) = fragments.get(name) {
                    measure_ast_selections(frag_sels, fragments, visiting, memo)
                } else {
                    AstFragMetrics {
                        expanded_fields: 1,
                        expanded_aliases: 0,
                        root_fields: 0,
                        selection_depth: 0,
                    }
                };
                visiting.remove(name);
                memo.insert(name.to_owned(), child);
                root_fields = root_fields.saturating_add(child.root_fields);
                expanded_fields = expanded_fields
                    .saturating_add(1)
                    .saturating_add(child.expanded_fields);
                expanded_aliases = expanded_aliases.saturating_add(child.expanded_aliases);
                selection_depth = selection_depth.max(child.selection_depth);
            }
        }
    }

    AstFragMetrics {
        expanded_fields,
        expanded_aliases,
        root_fields,
        selection_depth,
    }
}

const MAX_EMBEDDED_JSON_DEPTH: usize = 32;
const MAX_EMBEDDED_AST_EXPANSION_BYTES: usize = 2 * 1024 * 1024;
const MAX_EMBEDDED_AST_NODES: usize = 4_096;
const MAX_EMBEDDED_AST_SCAN_NODES: usize = 16_384;
const MAX_EMBEDDED_JSON_SCAN_NODES: usize = 100_000;

#[derive(Default)]
struct AstExpandBudget {
    bytes: usize,
    nodes: usize,
    gapql_parses: usize,
    ast_scan_nodes: usize,
    json_scan_nodes: usize,
}

impl AstExpandBudget {
    fn charge_gapql_parse(&mut self, limits: &LimitsConfig) -> GapResult<()> {
        let cap = usize::try_from(limits.max_pipeline_steps)
            .unwrap_or(64)
            .clamp(64, 128);
        self.gapql_parses = self.gapql_parses.saturating_add(1);
        if self.gapql_parses > cap {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!("embedded gapql parse count exceeds maximum {cap}"),
            ));
        }
        Ok(())
    }

    fn charge_ast_scan_node(&mut self) -> GapResult<()> {
        self.ast_scan_nodes = self.ast_scan_nodes.saturating_add(1);
        if self.ast_scan_nodes > MAX_EMBEDDED_AST_SCAN_NODES {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "embedded AST scan node count exceeds maximum {MAX_EMBEDDED_AST_SCAN_NODES}"
                ),
            ));
        }
        Ok(())
    }

    fn charge_json_scan_node(&mut self) -> GapResult<()> {
        self.json_scan_nodes = self.json_scan_nodes.saturating_add(1);
        if self.json_scan_nodes > MAX_EMBEDDED_JSON_SCAN_NODES {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "embedded JSON scan node count exceeds maximum {MAX_EMBEDDED_JSON_SCAN_NODES}"
                ),
            ));
        }
        Ok(())
    }

    fn charge_node(&mut self) -> GapResult<()> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_EMBEDDED_AST_NODES {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "embedded AST expansion node count exceeds maximum {MAX_EMBEDDED_AST_NODES}"
                ),
            ));
        }
        Ok(())
    }

    fn charge_bytes(&mut self, n: usize) -> GapResult<()> {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > MAX_EMBEDDED_AST_EXPANSION_BYTES {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "embedded AST expansion size exceeds maximum {MAX_EMBEDDED_AST_EXPANSION_BYTES} bytes"
                ),
            ));
        }
        Ok(())
    }

    fn charge_json_value(&mut self, val: &serde_json::Value, depth: usize) -> GapResult<()> {
        if depth > MAX_EMBEDDED_JSON_DEPTH {
            return Err(GapError::new(
                ErrorCode::DepthExceeded,
                "embedded AST value nesting depth exceeds limit",
            ));
        }
        self.charge_node()?;
        match val {
            serde_json::Value::Null | serde_json::Value::Bool(_) => self.charge_bytes(5),
            serde_json::Value::Number(_) => self.charge_bytes(24),
            serde_json::Value::String(s) => self.charge_bytes(s.len().saturating_add(2)),
            serde_json::Value::Array(items) => {
                self.charge_bytes(2)?;
                for item in items {
                    self.charge_json_value(item, depth + 1)?;
                }
                Ok(())
            }
            serde_json::Value::Object(map) => self.charge_json_map(map, depth),
        }
    }

    fn charge_json_map(
        &mut self,
        map: &serde_json::Map<String, serde_json::Value>,
        depth: usize,
    ) -> GapResult<()> {
        if depth > MAX_EMBEDDED_JSON_DEPTH {
            return Err(GapError::new(
                ErrorCode::DepthExceeded,
                "embedded AST value nesting depth exceeds limit",
            ));
        }
        self.charge_bytes(2)?;
        for (k, v) in map {
            self.charge_bytes(k.len().saturating_add(3))?;
            self.charge_json_value(v, depth + 1)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct VarScope<'a> {
    outer: Option<&'a serde_json::Map<String, serde_json::Value>>,
    defaults: Option<&'a serde_json::Map<String, serde_json::Value>>,
}

impl<'a> VarScope<'a> {
    fn get(&self, name: &str) -> Option<&'a serde_json::Value> {
        self.outer
            .and_then(|m| m.get(name))
            .or_else(|| self.defaults.and_then(|m| m.get(name)))
    }
}

#[derive(Clone)]
enum SiblingVars<'a> {
    Borrowed(&'a serde_json::Map<String, serde_json::Value>),
    Owned(std::sync::Arc<serde_json::Map<String, serde_json::Value>>),
}

impl<'a> SiblingVars<'a> {
    fn as_map(&self) -> &serde_json::Map<String, serde_json::Value> {
        match self {
            Self::Borrowed(m) => m,
            Self::Owned(m) => m.as_ref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum SiblingVarsKey {
    None,
    Var(String),
    Inline(usize),
}

fn ast_value_to_json_value(
    val: &Value,
    scope: VarScope<'_>,
    depth: usize,
    budget: &mut AstExpandBudget,
) -> GapResult<Option<serde_json::Value>> {
    if depth > MAX_EMBEDDED_JSON_DEPTH {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            "embedded AST value nesting depth exceeds limit",
        ));
    }
    budget.charge_node()?;
    match val {
        Value::Null => {
            budget.charge_bytes(4)?;
            Ok(Some(serde_json::Value::Null))
        }
        Value::Boolean(b) => {
            budget.charge_bytes(5)?;
            Ok(Some(serde_json::Value::Bool(*b)))
        }
        Value::Int(i) => {
            budget.charge_bytes(i.as_str().len())?;
            Ok(i.as_str().parse::<i64>().ok().map(serde_json::Value::from))
        }
        Value::Float(f) => {
            budget.charge_bytes(f.as_str().len())?;
            Ok(f.try_to_f64()
                .ok()
                .and_then(serde_json::Number::from_f64)
                .map(serde_json::Value::Number))
        }
        Value::String(s) => {
            budget.charge_bytes(s.len().saturating_add(2))?;
            Ok(Some(serde_json::Value::String(s.to_string())))
        }
        Value::Enum(e) => {
            budget.charge_bytes(e.as_str().len().saturating_add(2))?;
            Ok(Some(serde_json::Value::String(e.as_str().to_owned())))
        }
        Value::Variable(var) => match scope.get(var.as_str()) {
            Some(v) => {
                budget.charge_json_value(v, depth)?;
                Ok(Some(v.clone()))
            }
            None => Ok(None),
        },
        Value::List(items) => {
            budget.charge_bytes(2)?;
            let mut out = Vec::with_capacity(items.len().min(MAX_EMBEDDED_AST_NODES));
            for item in items {
                let jv = ast_value_to_json_value(item.as_ref(), scope, depth + 1, budget)?
                    .unwrap_or(serde_json::Value::Null);
                out.push(jv);
            }
            Ok(Some(serde_json::Value::Array(out)))
        }
        Value::Object(entries) => {
            budget.charge_bytes(2)?;
            let mut map = serde_json::Map::new();
            for (k, v) in entries {
                budget.charge_bytes(k.as_str().len().saturating_add(3))?;
                if let Some(jv) = ast_value_to_json_value(v.as_ref(), scope, depth + 1, budget)? {
                    map.insert(k.as_str().to_owned(), jv);
                }
            }
            Ok(Some(serde_json::Value::Object(map)))
        }
    }
}

fn ast_object_to_json_map(
    entries: &[(Name, apollo_compiler::Node<Value>)],
    scope: VarScope<'_>,
    budget: &mut AstExpandBudget,
) -> GapResult<serde_json::Map<String, serde_json::Value>> {
    budget.charge_bytes(2)?;
    let mut map = serde_json::Map::new();
    for (k, v) in entries {
        budget.charge_bytes(k.as_str().len().saturating_add(3))?;
        if let Some(jv) = ast_value_to_json_value(v.as_ref(), scope, 1, budget)? {
            map.insert(k.as_str().to_owned(), jv);
        }
    }
    Ok(map)
}

fn resolve_sibling_vars<'a>(
    val: &Value,
    scope: VarScope<'a>,
    budget: &mut AstExpandBudget,
    inline_counter: &mut usize,
) -> GapResult<(Option<SiblingVars<'a>>, SiblingVarsKey)> {
    match val {
        Value::Variable(var_name) => match scope
            .get(var_name.as_str())
            .and_then(serde_json::Value::as_object)
        {
            Some(obj) => Ok((
                Some(SiblingVars::Borrowed(obj)),
                SiblingVarsKey::Var(var_name.as_str().to_owned()),
            )),
            None => Ok((None, SiblingVarsKey::None)),
        },
        Value::Object(inline_entries) => {
            let map = ast_object_to_json_map(inline_entries, scope, budget)?;
            *inline_counter = inline_counter.saturating_add(1);
            Ok((
                Some(SiblingVars::Owned(std::sync::Arc::new(map))),
                SiblingVarsKey::Inline(*inline_counter),
            ))
        }
        _ => Ok((None, SiblingVarsKey::None)),
    }
}

type EmbeddedVarEntry<'a> = (String, Option<SiblingVars<'a>>);

fn scan_json_map_for_embedded_gapql_inner(
    map: &serde_json::Map<String, serde_json::Value>,
    limits: &LimitsConfig,
    json_depth: usize,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
    skip_top_keys: Option<&HashSet<String>>,
    budget: &mut AstExpandBudget,
) -> GapResult<()> {
    budget.charge_json_scan_node()?;
    if json_depth > MAX_EMBEDDED_JSON_DEPTH {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            "JSON structural nesting depth exceeds limit",
        ));
    }
    let sibling_vars = map.get("variables").and_then(serde_json::Value::as_object);
    for (k, v) in map {
        if json_depth == 0
            && let Some(skip) = skip_top_keys
            && skip.contains(k.as_str())
        {
            continue;
        }
        if k == "gapql"
            && let Some(s) = v.as_str()
        {
            check_raw_gapql_with_vars_pre_validation_limits_inner(
                s,
                sibling_vars,
                limits,
                embed_depth + 1,
                scan_unreferenced_gapql_var,
                budget,
            )?;
        } else {
            scan_json_vars_for_embedded_gapql_inner(
                v,
                limits,
                json_depth + 1,
                embed_depth,
                scan_unreferenced_gapql_var,
                budget,
            )?;
        }
    }
    Ok(())
}

fn scan_json_vars_for_embedded_gapql_inner(
    val: &serde_json::Value,
    limits: &LimitsConfig,
    json_depth: usize,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
    budget: &mut AstExpandBudget,
) -> GapResult<()> {
    budget.charge_json_scan_node()?;
    if json_depth > MAX_EMBEDDED_JSON_DEPTH {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            "JSON structural nesting depth exceeds limit",
        ));
    }
    match val {
        serde_json::Value::Object(map) => scan_json_map_for_embedded_gapql_inner(
            map,
            limits,
            json_depth,
            embed_depth,
            scan_unreferenced_gapql_var,
            None,
            budget,
        ),
        serde_json::Value::Array(items) => {
            for item in items {
                scan_json_vars_for_embedded_gapql_inner(
                    item,
                    limits,
                    json_depth + 1,
                    embed_depth,
                    scan_unreferenced_gapql_var,
                    budget,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Scans a JSON value (e.g. GraphQL `variables` for hash-only APQ requests) for nested `gapql`
/// documents and enforces pre-validation AST limits with bounded expansion (`M20 C-03`).
pub fn scan_json_vars_for_embedded_gapql(
    val: &serde_json::Value,
    limits: &LimitsConfig,
    json_depth: usize,
    embed_depth: usize,
) -> GapResult<()> {
    let mut budget = AstExpandBudget::default();
    scan_json_vars_for_embedded_gapql_inner(val, limits, json_depth, embed_depth, true, &mut budget)
}

#[allow(clippy::too_many_arguments)]
fn scan_ast_value_for_embedded_gapql<'a>(
    val: &Value,
    limits: &LimitsConfig,
    embed_depth: usize,
    scope: VarScope<'a>,
    in_gap_step_context: bool,
    scan_unreferenced_gapql_var: bool,
    budget: &mut AstExpandBudget,
    inline_counter: &mut usize,
    seen_embedded_vars: &mut HashSet<(String, SiblingVarsKey)>,
    embedded_vars: &mut Vec<EmbeddedVarEntry<'a>>,
) -> GapResult<()> {
    if !in_gap_step_context {
        return Ok(());
    }
    budget.charge_ast_scan_node()?;
    match val {
        Value::Object(entries) => {
            let mut seen_keys: HashSet<&str> = HashSet::with_capacity(entries.len());
            for (k, _) in entries {
                if !seen_keys.insert(k.as_str()) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "duplicate input object field `{}` is not permitted",
                            k.as_str()
                        ),
                    ));
                }
            }
            let (sibling_vars, sibling_key) = match entries
                .iter()
                .find(|(k, _)| k.as_str() == "variables")
            {
                Some((_, v)) => resolve_sibling_vars(v.as_ref(), scope, budget, inline_counter)?,
                None => (None, SiblingVarsKey::None),
            };
            for (k, v) in entries {
                if k.as_str() == "steps"
                    && let Value::List(items) = v.as_ref()
                    && items.len() > limits.max_pipeline_steps as usize
                {
                    return Err(GapError::new(
                        ErrorCode::ComplexityExceeded,
                        format!(
                            "pipeline/task step count {} exceeds maximum {}",
                            items.len(),
                            limits.max_pipeline_steps
                        ),
                    ));
                }
                if k.as_str() == "gapql" {
                    match v.as_ref() {
                        Value::String(s) => {
                            check_raw_gapql_with_vars_pre_validation_limits_inner(
                                s,
                                sibling_vars.as_ref().map(SiblingVars::as_map),
                                limits,
                                embed_depth + 1,
                                scan_unreferenced_gapql_var,
                                budget,
                            )?;
                        }
                        Value::Variable(var) => {
                            let dedup_key = (var.as_str().to_owned(), sibling_key.clone());
                            if seen_embedded_vars.insert(dedup_key) {
                                embedded_vars.push((var.as_str().to_owned(), sibling_vars.clone()));
                            }
                        }
                        _ => {
                            scan_ast_value_for_embedded_gapql(
                                v.as_ref(),
                                limits,
                                embed_depth,
                                scope,
                                true,
                                scan_unreferenced_gapql_var,
                                budget,
                                inline_counter,
                                seen_embedded_vars,
                                embedded_vars,
                            )?;
                        }
                    }
                } else {
                    scan_ast_value_for_embedded_gapql(
                        v.as_ref(),
                        limits,
                        embed_depth,
                        scope,
                        true,
                        scan_unreferenced_gapql_var,
                        budget,
                        inline_counter,
                        seen_embedded_vars,
                        embedded_vars,
                    )?;
                }
            }
        }
        Value::List(items) => {
            for item in items {
                scan_ast_value_for_embedded_gapql(
                    item.as_ref(),
                    limits,
                    embed_depth,
                    scope,
                    true,
                    scan_unreferenced_gapql_var,
                    budget,
                    inline_counter,
                    seen_embedded_vars,
                    embedded_vars,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_ast_selections_for_embedded_gapql<'a>(
    selections: &[Selection],
    limits: &LimitsConfig,
    embed_depth: usize,
    scope: VarScope<'a>,
    scan_unreferenced_gapql_var: bool,
    budget: &mut AstExpandBudget,
    inline_counter: &mut usize,
    seen_embedded_vars: &mut HashSet<(String, SiblingVarsKey)>,
    embedded_vars: &mut Vec<EmbeddedVarEntry<'a>>,
    embedded_input_vars: &mut HashSet<String>,
) -> GapResult<()> {
    for sel in selections {
        budget.charge_ast_scan_node()?;
        match sel {
            Selection::Field(field) => {
                let fname = field.name.as_str();
                let is_explain = fname == "explain";
                let is_gap_step_field = matches!(fname, "submitTask" | "runPipeline" | "pipeline");
                if is_explain || is_gap_step_field {
                    let mut seen_args: HashSet<&str> =
                        HashSet::with_capacity(field.arguments.len());
                    for arg in &field.arguments {
                        if !seen_args.insert(arg.name.as_str()) {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!(
                                    "duplicate argument `{}` on `{fname}` is not permitted",
                                    arg.name.as_str()
                                ),
                            ));
                        }
                    }
                }
                if is_explain {
                    let (explain_vars, explain_key) = match field
                        .arguments
                        .iter()
                        .find(|a| a.name.as_str() == "variables")
                    {
                        Some(a) => {
                            resolve_sibling_vars(a.value.as_ref(), scope, budget, inline_counter)?
                        }
                        None => (None, SiblingVarsKey::None),
                    };
                    for arg in &field.arguments {
                        if arg.name.as_str() == "document" {
                            match arg.value.as_ref() {
                                Value::String(s) => {
                                    check_raw_gapql_with_vars_pre_validation_limits_inner(
                                        s,
                                        explain_vars.as_ref().map(SiblingVars::as_map),
                                        limits,
                                        embed_depth + 1,
                                        scan_unreferenced_gapql_var,
                                        budget,
                                    )?;
                                }
                                Value::Variable(var) => {
                                    let dedup_key = (var.as_str().to_owned(), explain_key.clone());
                                    if seen_embedded_vars.insert(dedup_key) {
                                        embedded_vars
                                            .push((var.as_str().to_owned(), explain_vars.clone()));
                                    }
                                }
                                _ => {
                                    scan_ast_value_for_embedded_gapql(
                                        arg.value.as_ref(),
                                        limits,
                                        embed_depth,
                                        scope,
                                        true,
                                        scan_unreferenced_gapql_var,
                                        budget,
                                        inline_counter,
                                        seen_embedded_vars,
                                        embedded_vars,
                                    )?;
                                }
                            }
                        } else {
                            scan_ast_value_for_embedded_gapql(
                                arg.value.as_ref(),
                                limits,
                                embed_depth,
                                scope,
                                true,
                                scan_unreferenced_gapql_var,
                                budget,
                                inline_counter,
                                seen_embedded_vars,
                                embedded_vars,
                            )?;
                        }
                    }
                } else if is_gap_step_field {
                    for arg in &field.arguments {
                        let arg_name = arg.name.as_str();
                        if arg_name == "input"
                            && let Value::Variable(var) = arg.value.as_ref()
                        {
                            embedded_input_vars.insert(var.as_str().to_owned());
                        } else if arg_name == "gapql" {
                            match arg.value.as_ref() {
                                Value::String(s) => {
                                    check_raw_gapql_with_vars_pre_validation_limits_inner(
                                        s,
                                        None,
                                        limits,
                                        embed_depth + 1,
                                        scan_unreferenced_gapql_var,
                                        budget,
                                    )?;
                                }
                                Value::Variable(var) => {
                                    let dedup_key = (var.as_str().to_owned(), SiblingVarsKey::None);
                                    if seen_embedded_vars.insert(dedup_key) {
                                        embedded_vars.push((var.as_str().to_owned(), None));
                                    }
                                }
                                _ => {
                                    scan_ast_value_for_embedded_gapql(
                                        arg.value.as_ref(),
                                        limits,
                                        embed_depth,
                                        scope,
                                        true,
                                        scan_unreferenced_gapql_var,
                                        budget,
                                        inline_counter,
                                        seen_embedded_vars,
                                        embedded_vars,
                                    )?;
                                }
                            }
                        } else {
                            scan_ast_value_for_embedded_gapql(
                                arg.value.as_ref(),
                                limits,
                                embed_depth,
                                scope,
                                true,
                                scan_unreferenced_gapql_var,
                                budget,
                                inline_counter,
                                seen_embedded_vars,
                                embedded_vars,
                            )?;
                        }
                    }
                }
                scan_ast_selections_for_embedded_gapql(
                    &field.selection_set,
                    limits,
                    embed_depth,
                    scope,
                    scan_unreferenced_gapql_var,
                    budget,
                    inline_counter,
                    seen_embedded_vars,
                    embedded_vars,
                    embedded_input_vars,
                )?;
            }
            Selection::InlineFragment(inline) => {
                scan_ast_selections_for_embedded_gapql(
                    &inline.selection_set,
                    limits,
                    embed_depth,
                    scope,
                    scan_unreferenced_gapql_var,
                    budget,
                    inline_counter,
                    seen_embedded_vars,
                    embedded_vars,
                    embedded_input_vars,
                )?;
            }
            Selection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

fn collect_reachable_fragments<'a>(
    selections: &'a [Selection],
    fragments: &HashMap<&'a str, &'a [Selection]>,
    out: &mut HashSet<&'a str>,
) {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                collect_reachable_fragments(&field.selection_set, fragments, out);
            }
            Selection::InlineFragment(inline) => {
                collect_reachable_fragments(&inline.selection_set, fragments, out);
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.fragment_name.as_str();
                if out.insert(name)
                    && let Some(frag_sels) = fragments.get(name)
                {
                    collect_reachable_fragments(frag_sels, fragments, out);
                }
            }
        }
    }
}

fn check_raw_gapql_with_vars_pre_validation_limits_inner(
    query: &str,
    variables: Option<&serde_json::Map<String, serde_json::Value>>,
    limits: &LimitsConfig,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
    budget: &mut AstExpandBudget,
) -> GapResult<()> {
    if embed_depth > MAX_EMBEDDED_GAPQL_DEPTH {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            format!("nested gapql depth exceeds maximum {MAX_EMBEDDED_GAPQL_DEPTH}"),
        ));
    }
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.starts_with("compensate:") {
        return Ok(());
    }
    budget.charge_gapql_parse(limits)?;
    let ast_doc = crate::schema::bounded_parser()
        .parse_ast(query, "gapql")
        .map_err(|_| {
            GapError::new(
                ErrorCode::ParseError,
                "invalid GraphQL syntax or parser token/recursion limit exceeded",
            )
        })?;
    let provided_len = variables.map_or(0, serde_json::Map::len);
    check_ast_pre_validation_limits_inner(
        &ast_doc,
        provided_len,
        variables,
        limits,
        embed_depth,
        scan_unreferenced_gapql_var,
        budget,
    )
}

fn check_raw_gapql_pre_validation_limits_inner(
    query: &str,
    provided_variables_len: usize,
    limits: &LimitsConfig,
    embed_depth: usize,
) -> GapResult<()> {
    if embed_depth > MAX_EMBEDDED_GAPQL_DEPTH {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            format!("nested gapql depth exceeds maximum {MAX_EMBEDDED_GAPQL_DEPTH}"),
        ));
    }
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.starts_with("compensate:") {
        return Ok(());
    }
    let mut budget = AstExpandBudget::default();
    budget.charge_gapql_parse(limits)?;
    let ast_doc = crate::schema::bounded_parser()
        .parse_ast(query, "gapql")
        .map_err(|_| {
            GapError::new(
                ErrorCode::ParseError,
                "invalid GraphQL syntax or parser token/recursion limit exceeded",
            )
        })?;
    check_ast_pre_validation_limits_inner(
        &ast_doc,
        provided_variables_len,
        None,
        limits,
        embed_depth,
        true,
        &mut budget,
    )
}

/// Parses a raw GraphQL / `gapql` string at a caller-supplied embedding depth while also
/// scanning `variables` (and forwarding sibling `variables` maps into nested `gapql`/`explain`
/// documents) for fragment-DAG bombs and nesting depth violations, with configurable scanning of
/// unreferenced `variables["gapql"]` entries.
pub fn check_raw_gapql_with_vars_pre_validation_limits_at_depth_opts(
    query: &str,
    variables: Option<&serde_json::Map<String, serde_json::Value>>,
    limits: &LimitsConfig,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
) -> GapResult<()> {
    let mut budget = AstExpandBudget::default();
    check_raw_gapql_with_vars_pre_validation_limits_inner(
        query,
        variables,
        limits,
        embed_depth,
        scan_unreferenced_gapql_var,
        &mut budget,
    )
}

/// Parses a raw GraphQL / `gapql` string at a caller-supplied embedding depth while also
/// scanning `variables` (and forwarding sibling `variables` maps into nested `gapql`/`explain`
/// documents) for fragment-DAG bombs and nesting depth violations.
pub fn check_raw_gapql_with_vars_pre_validation_limits_at_depth(
    query: &str,
    variables: Option<&serde_json::Map<String, serde_json::Value>>,
    limits: &LimitsConfig,
    embed_depth: usize,
) -> GapResult<()> {
    check_raw_gapql_with_vars_pre_validation_limits_at_depth_opts(
        query,
        variables,
        limits,
        embed_depth,
        true,
    )
}

/// Parses a raw GraphQL / `gapql` string at a caller-supplied embedding depth (e.g. `1` when
/// extracted from JSON tool input fields) and enforces fast fail-closed AST-level limits.
pub fn check_raw_gapql_pre_validation_limits_at_depth(
    query: &str,
    provided_variables_len: usize,
    limits: &LimitsConfig,
    embed_depth: usize,
) -> GapResult<()> {
    check_raw_gapql_pre_validation_limits_inner(query, provided_variables_len, limits, embed_depth)
}

/// Parses a raw GraphQL / `gapql` string with `bounded_parser()` and enforces fast fail-closed
/// AST-level limits (including O(N) fragment-DAG expansion and embedded `gapql` scanning).
pub fn check_raw_gapql_pre_validation_limits(
    query: &str,
    provided_variables_len: usize,
    limits: &LimitsConfig,
) -> GapResult<()> {
    check_raw_gapql_pre_validation_limits_inner(query, provided_variables_len, limits, 0)
}

fn check_embedded_var_entries(
    entries: &[EmbeddedVarEntry<'_>],
    scope: VarScope<'_>,
    default_strings: &HashMap<String, Vec<String>>,
    limits: &LimitsConfig,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
    budget: &mut AstExpandBudget,
) -> GapResult<()> {
    for (vname, sibling_vars) in entries {
        let sibling_map = sibling_vars.as_ref().map(SiblingVars::as_map);
        let runtime_str = scope.get(vname).and_then(serde_json::Value::as_str);
        if let Some(s) = runtime_str {
            check_raw_gapql_with_vars_pre_validation_limits_inner(
                s,
                sibling_map,
                limits,
                embed_depth + 1,
                scan_unreferenced_gapql_var,
                budget,
            )?;
        }
        if let Some(defaults) = default_strings.get(vname) {
            for def_s in defaults {
                if runtime_str != Some(def_s.as_str()) {
                    check_raw_gapql_with_vars_pre_validation_limits_inner(
                        def_s,
                        sibling_map,
                        limits,
                        embed_depth + 1,
                        scan_unreferenced_gapql_var,
                        budget,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn check_ast_pre_validation_limits_inner(
    ast_doc: &ast::Document,
    provided_variables_len: usize,
    outer_vars: Option<&serde_json::Map<String, serde_json::Value>>,
    limits: &LimitsConfig,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
    budget: &mut AstExpandBudget,
) -> GapResult<()> {
    check_variable_map_size(provided_variables_len, limits)?;

    // Fast structural pass BEFORE any AST value expansion or embedded `gapql` parsing (`H-02`).
    let mut declared_vars = 0_u64;
    let mut ast_aliases = 0_u64;
    let mut fragments: HashMap<&str, &[Selection]> = HashMap::new();
    for def in &ast_doc.definitions {
        match def {
            Definition::OperationDefinition(op) => {
                declared_vars = declared_vars.saturating_add(op.variables.len() as u64);
                ast_aliases =
                    ast_aliases.saturating_add(count_ast_selections_aliases(&op.selection_set));
            }
            Definition::FragmentDefinition(frag) => {
                ast_aliases =
                    ast_aliases.saturating_add(count_ast_selections_aliases(&frag.selection_set));
                fragments.insert(frag.name.as_str(), &frag.selection_set);
            }
            _ => {}
        }
    }

    let max_vars = u64::from(limits.max_variables);
    if declared_vars > max_vars {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("declared variables count {declared_vars} exceeds maximum {max_vars}"),
        ));
    }

    let max_aliases = u64::from(limits.max_aliases);
    if ast_aliases > max_aliases {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("alias count {ast_aliases} exceeds maximum {max_aliases}"),
        ));
    }

    let max_roots = u64::from(limits.max_root_fields);
    let max_depth = u64::from(limits.max_selection_depth);
    let expanded_cap = MAX_EXPANDED_FIELDS.max(max_roots).max(max_aliases);
    let mut visiting = HashSet::new();
    let mut memo = HashMap::new();

    for def in &ast_doc.definitions {
        let (is_op, metrics) = match def {
            Definition::OperationDefinition(op) => (
                true,
                measure_ast_selections(&op.selection_set, &fragments, &mut visiting, &mut memo),
            ),
            Definition::FragmentDefinition(frag) => {
                let name = frag.name.as_str();
                let m = if let Some(&cached) = memo.get(name) {
                    cached
                } else {
                    visiting.insert(name.to_owned());
                    let computed = measure_ast_selections(
                        &frag.selection_set,
                        &fragments,
                        &mut visiting,
                        &mut memo,
                    );
                    visiting.remove(name);
                    memo.insert(name.to_owned(), computed);
                    computed
                };
                (false, m)
            }
            _ => continue,
        };

        if metrics.expanded_fields > expanded_cap {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "expanded field count {} exceeds maximum {expanded_cap}",
                    metrics.expanded_fields
                ),
            ));
        }
        if metrics.expanded_aliases > max_aliases {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "alias count {} exceeds maximum {max_aliases}",
                    metrics.expanded_aliases
                ),
            ));
        }
        if is_op && metrics.root_fields > max_roots {
            return Err(GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "root field count {} exceeds maximum {max_roots}",
                    metrics.root_fields
                ),
            ));
        }
        if metrics.selection_depth > max_depth {
            return Err(GapError::new(
                ErrorCode::DepthExceeded,
                format!(
                    "selection depth {} exceeds maximum {max_depth}",
                    metrics.selection_depth
                ),
            ));
        }
    }

    // Per-operation reachable fragment scanning with zero-copy `VarScope` (`R11-H-02`, `R11-H-03`,
    // `R11-M-01`, `R11-L-01`). Never clones or charges unrelated `outer_vars`.
    let mut visited_frags_any_op: HashSet<&str> = HashSet::new();
    let mut scanned_frags_no_defaults: HashSet<&str> = HashSet::new();
    let mut scanned_outer_input_vars: HashSet<String> = HashSet::new();
    let empty_scope = VarScope {
        outer: None,
        defaults: None,
    };

    for def in &ast_doc.definitions {
        if let Definition::OperationDefinition(op) = def {
            let mut op_defaults: Option<serde_json::Map<String, serde_json::Value>> = None;
            let mut op_default_strings: HashMap<String, Vec<String>> = HashMap::new();

            for vd in &op.variables {
                if let Some(default_val) = &vd.default_value {
                    let converted =
                        ast_value_to_json_value(default_val.as_ref(), empty_scope, 0, budget)?;
                    if let Some(serde_json::Value::String(ref def_s)) = converted {
                        op_default_strings
                            .entry(vd.name.as_str().to_owned())
                            .or_default()
                            .push(def_s.clone());
                    }
                    if let Some(val) = converted {
                        op_defaults
                            .get_or_insert_with(serde_json::Map::new)
                            .insert(vd.name.as_str().to_owned(), val);
                    }
                }
            }

            let scope = VarScope {
                outer: outer_vars,
                defaults: op_defaults.as_ref(),
            };
            let mut op_frags: HashSet<&str> = HashSet::new();
            collect_reachable_fragments(&op.selection_set, &fragments, &mut op_frags);
            visited_frags_any_op.extend(op_frags.iter().copied());

            let mut inline_counter = 0_usize;
            let mut seen_embedded_vars: HashSet<(String, SiblingVarsKey)> = HashSet::new();
            let mut embedded_vars: Vec<EmbeddedVarEntry<'_>> = Vec::new();
            let mut embedded_input_vars: HashSet<String> = HashSet::new();

            scan_ast_selections_for_embedded_gapql(
                &op.selection_set,
                limits,
                embed_depth,
                scope,
                scan_unreferenced_gapql_var,
                budget,
                &mut inline_counter,
                &mut seen_embedded_vars,
                &mut embedded_vars,
                &mut embedded_input_vars,
            )?;

            for &frag_name in &op_frags {
                if op_defaults.is_none() && !scanned_frags_no_defaults.insert(frag_name) {
                    continue;
                }
                if let Some(frag_sels) = fragments.get(frag_name) {
                    scan_ast_selections_for_embedded_gapql(
                        frag_sels,
                        limits,
                        embed_depth,
                        scope,
                        scan_unreferenced_gapql_var,
                        budget,
                        &mut inline_counter,
                        &mut seen_embedded_vars,
                        &mut embedded_vars,
                        &mut embedded_input_vars,
                    )?;
                }
            }

            check_embedded_var_entries(
                &embedded_vars,
                scope,
                &op_default_strings,
                limits,
                embed_depth,
                scan_unreferenced_gapql_var,
                budget,
            )?;
            for in_var in &embedded_input_vars {
                if let Some(val) = outer_vars.and_then(|m| m.get(in_var))
                    && scanned_outer_input_vars.insert(in_var.clone())
                {
                    scan_json_vars_for_embedded_gapql_inner(
                        val,
                        limits,
                        0,
                        embed_depth,
                        scan_unreferenced_gapql_var,
                        budget,
                    )?;
                }
                if let Some(def_val) = op_defaults.as_ref().and_then(|m| m.get(in_var)) {
                    scan_json_vars_for_embedded_gapql_inner(
                        def_val,
                        limits,
                        0,
                        embed_depth,
                        scan_unreferenced_gapql_var,
                        budget,
                    )?;
                }
            }
        }
    }

    let orphan_scope = VarScope {
        outer: outer_vars,
        defaults: None,
    };
    let empty_default_strings: HashMap<String, Vec<String>> = HashMap::new();
    for def in &ast_doc.definitions {
        if let Definition::FragmentDefinition(frag) = def
            && !visited_frags_any_op.contains(frag.name.as_str())
        {
            let mut inline_counter = 0_usize;
            let mut seen_embedded_vars: HashSet<(String, SiblingVarsKey)> = HashSet::new();
            let mut embedded_vars: Vec<EmbeddedVarEntry<'_>> = Vec::new();
            let mut embedded_input_vars: HashSet<String> = HashSet::new();
            scan_ast_selections_for_embedded_gapql(
                &frag.selection_set,
                limits,
                embed_depth,
                orphan_scope,
                scan_unreferenced_gapql_var,
                budget,
                &mut inline_counter,
                &mut seen_embedded_vars,
                &mut embedded_vars,
                &mut embedded_input_vars,
            )?;
            check_embedded_var_entries(
                &embedded_vars,
                orphan_scope,
                &empty_default_strings,
                limits,
                embed_depth,
                scan_unreferenced_gapql_var,
                budget,
            )?;
            if let Some(vars) = outer_vars {
                for in_var in &embedded_input_vars {
                    if let Some(val) = vars.get(in_var)
                        && scanned_outer_input_vars.insert(in_var.clone())
                    {
                        scan_json_vars_for_embedded_gapql_inner(
                            val,
                            limits,
                            0,
                            embed_depth,
                            scan_unreferenced_gapql_var,
                            budget,
                        )?;
                    }
                }
            }
        }
    }

    if scan_unreferenced_gapql_var && let Some(vars) = outer_vars {
        scan_json_map_for_embedded_gapql_inner(
            vars,
            limits,
            0,
            embed_depth,
            true,
            Some(&scanned_outer_input_vars),
            budget,
        )?;
    }

    Ok(())
}

/// Returns `true` when `doc` contains any `explain`, `submitTask`, `pipeline`, or `runPipeline`
/// selection anywhere in its operations or fragments (cycle-safe; walks definitions directly).
#[must_use]
pub fn executable_document_has_embedded_gapql(doc: &apollo_compiler::ExecutableDocument) -> bool {
    fn selections_have_embedded(selections: &[apollo_compiler::executable::Selection]) -> bool {
        for sel in selections {
            match sel {
                apollo_compiler::executable::Selection::Field(field) => {
                    if matches!(
                        field.name.as_str(),
                        "explain" | "submitTask" | "pipeline" | "runPipeline"
                    ) || selections_have_embedded(&field.selection_set.selections)
                    {
                        return true;
                    }
                }
                apollo_compiler::executable::Selection::InlineFragment(inline) => {
                    if selections_have_embedded(&inline.selection_set.selections) {
                        return true;
                    }
                }
                apollo_compiler::executable::Selection::FragmentSpread(_) => {}
            }
        }
        false
    }

    if let Some(anon) = &doc.operations.anonymous
        && selections_have_embedded(&anon.selection_set.selections)
    {
        return true;
    }
    for op in doc.operations.named.values() {
        if selections_have_embedded(&op.selection_set.selections) {
            return true;
        }
    }
    for frag in doc.fragments.values() {
        if selections_have_embedded(&frag.selection_set.selections) {
            return true;
        }
    }
    false
}

/// Enforces fast AST-level limits at a caller-supplied embedding depth while also scanning
/// `variables` (and forwarding sibling `variables` maps into nested `gapql`/`explain` docs),
/// with configurable scanning of unreferenced `variables["gapql"]` entries.
pub fn check_ast_with_vars_pre_validation_limits_at_depth_opts(
    ast_doc: &ast::Document,
    variables: Option<&serde_json::Map<String, serde_json::Value>>,
    limits: &LimitsConfig,
    embed_depth: usize,
    scan_unreferenced_gapql_var: bool,
) -> GapResult<()> {
    let provided_len = variables.map_or(0, serde_json::Map::len);
    let mut budget = AstExpandBudget::default();
    check_ast_pre_validation_limits_inner(
        ast_doc,
        provided_len,
        variables,
        limits,
        embed_depth,
        scan_unreferenced_gapql_var,
        &mut budget,
    )
}

/// Enforces fast AST-level limits at a caller-supplied embedding depth while also scanning
/// `variables` (and forwarding sibling `variables` maps into nested `gapql`/`explain` docs).
pub fn check_ast_with_vars_pre_validation_limits_at_depth(
    ast_doc: &ast::Document,
    variables: Option<&serde_json::Map<String, serde_json::Value>>,
    limits: &LimitsConfig,
    embed_depth: usize,
) -> GapResult<()> {
    check_ast_with_vars_pre_validation_limits_at_depth_opts(
        ast_doc,
        variables,
        limits,
        embed_depth,
        true,
    )
}

/// Enforces fast AST-level limits at a caller-supplied embedding depth (e.g. `1` when extracted
/// from nested `gapql` fields in `submitTask`, `pipeline`, `explain`, or `A2A`).
pub fn check_ast_pre_validation_limits_at_depth(
    ast_doc: &ast::Document,
    provided_variables_len: usize,
    limits: &LimitsConfig,
    embed_depth: usize,
) -> GapResult<()> {
    let mut budget = AstExpandBudget::default();
    check_ast_pre_validation_limits_inner(
        ast_doc,
        provided_variables_len,
        None,
        limits,
        embed_depth,
        true,
        &mut budget,
    )
}

/// Enforces fast AST-level limits (declared variables, literal AST aliases, embedded `gapql`,
/// and O(N) memoized fragment-DAG expansion bounds) prior to schema validation so adversarial
/// inputs fail before building executable IR or entering visibility walks.
pub fn check_ast_pre_validation_limits(
    ast_doc: &ast::Document,
    provided_variables_len: usize,
    limits: &LimitsConfig,
) -> GapResult<()> {
    let mut budget = AstExpandBudget::default();
    check_ast_pre_validation_limits_inner(
        ast_doc,
        provided_variables_len,
        None,
        limits,
        0,
        true,
        &mut budget,
    )
}

fn count_root_fields_exec(
    doc: &apollo_compiler::ExecutableDocument,
    selections: &[apollo_compiler::executable::Selection],
    visiting: &mut HashSet<Name>,
    memo: &mut HashMap<Name, u64>,
) -> u64 {
    let mut count = 0_u64;
    for sel in selections {
        match sel {
            apollo_compiler::executable::Selection::Field(_) => {
                count = count.saturating_add(1);
            }
            apollo_compiler::executable::Selection::InlineFragment(inline) => {
                count = count.saturating_add(count_root_fields_exec(
                    doc,
                    &inline.selection_set.selections,
                    visiting,
                    memo,
                ));
            }
            apollo_compiler::executable::Selection::FragmentSpread(spread) => {
                if let Some(&cached) = memo.get(&spread.fragment_name) {
                    count = count.saturating_add(cached);
                } else if visiting.insert(spread.fragment_name.clone()) {
                    let frag_count = doc.fragments.get(&spread.fragment_name).map_or(0, |frag| {
                        count_root_fields_exec(doc, &frag.selection_set.selections, visiting, memo)
                    });
                    visiting.remove(&spread.fragment_name);
                    memo.insert(spread.fragment_name.clone(), frag_count);
                    count = count.saturating_add(frag_count);
                }
            }
        }
    }
    count
}

fn count_expanded_aliases_exec(
    doc: &apollo_compiler::ExecutableDocument,
    selections: &[apollo_compiler::executable::Selection],
    visiting: &mut HashSet<Name>,
    memo: &mut HashMap<Name, u64>,
) -> u64 {
    let mut total = 0_u64;
    for sel in selections {
        match sel {
            apollo_compiler::executable::Selection::Field(field) => {
                if field.alias.is_some() {
                    total = total.saturating_add(1);
                }
                total = total.saturating_add(count_expanded_aliases_exec(
                    doc,
                    &field.selection_set.selections,
                    visiting,
                    memo,
                ));
            }
            apollo_compiler::executable::Selection::InlineFragment(inline) => {
                total = total.saturating_add(count_expanded_aliases_exec(
                    doc,
                    &inline.selection_set.selections,
                    visiting,
                    memo,
                ));
            }
            apollo_compiler::executable::Selection::FragmentSpread(spread) => {
                if let Some(&cached) = memo.get(&spread.fragment_name) {
                    total = total.saturating_add(cached);
                } else if visiting.insert(spread.fragment_name.clone()) {
                    let frag_aliases = doc.fragments.get(&spread.fragment_name).map_or(0, |frag| {
                        count_expanded_aliases_exec(
                            doc,
                            &frag.selection_set.selections,
                            visiting,
                            memo,
                        )
                    });
                    visiting.remove(&spread.fragment_name);
                    memo.insert(spread.fragment_name.clone(), frag_aliases);
                    total = total.saturating_add(frag_aliases);
                }
            }
        }
    }
    total
}

fn count_expanded_fields_exec(
    doc: &apollo_compiler::ExecutableDocument,
    selections: &[apollo_compiler::executable::Selection],
    visiting: &mut HashSet<Name>,
    memo: &mut HashMap<Name, u64>,
) -> u64 {
    let mut total = 0_u64;
    for sel in selections {
        match sel {
            apollo_compiler::executable::Selection::Field(field) => {
                total = total.saturating_add(1);
                total = total.saturating_add(count_expanded_fields_exec(
                    doc,
                    &field.selection_set.selections,
                    visiting,
                    memo,
                ));
            }
            apollo_compiler::executable::Selection::InlineFragment(inline) => {
                total = total.saturating_add(count_expanded_fields_exec(
                    doc,
                    &inline.selection_set.selections,
                    visiting,
                    memo,
                ));
            }
            apollo_compiler::executable::Selection::FragmentSpread(spread) => {
                if let Some(&cached) = memo.get(&spread.fragment_name) {
                    total = total.saturating_add(cached);
                } else if visiting.insert(spread.fragment_name.clone()) {
                    let frag_fields = doc.fragments.get(&spread.fragment_name).map_or(0, |frag| {
                        count_expanded_fields_exec(
                            doc,
                            &frag.selection_set.selections,
                            visiting,
                            memo,
                        )
                    });
                    visiting.remove(&spread.fragment_name);
                    memo.insert(spread.fragment_name.clone(), frag_fields);
                    total = total.saturating_add(frag_fields);
                }
            }
        }
    }
    total
}

fn max_selection_depth_exec(
    doc: &apollo_compiler::ExecutableDocument,
    selections: &[apollo_compiler::executable::Selection],
    visiting: &mut HashSet<Name>,
    memo: &mut HashMap<Name, u64>,
) -> u64 {
    let mut max_depth = 0_u64;
    for sel in selections {
        let candidate = match sel {
            apollo_compiler::executable::Selection::Field(field) => {
                let child_depth =
                    max_selection_depth_exec(doc, &field.selection_set.selections, visiting, memo);
                1_u64.saturating_add(child_depth)
            }
            apollo_compiler::executable::Selection::InlineFragment(inline) => {
                max_selection_depth_exec(doc, &inline.selection_set.selections, visiting, memo)
            }
            apollo_compiler::executable::Selection::FragmentSpread(spread) => {
                if let Some(&cached) = memo.get(&spread.fragment_name) {
                    cached
                } else if visiting.insert(spread.fragment_name.clone()) {
                    let frag_depth = doc.fragments.get(&spread.fragment_name).map_or(0, |frag| {
                        max_selection_depth_exec(
                            doc,
                            &frag.selection_set.selections,
                            visiting,
                            memo,
                        )
                    });
                    visiting.remove(&spread.fragment_name);
                    memo.insert(spread.fragment_name.clone(), frag_depth);
                    frag_depth
                } else {
                    0
                }
            }
        };
        if candidate > max_depth {
            max_depth = candidate;
        }
    }
    max_depth
}

pub(crate) fn extract_i64_from_ast_or_vars(
    val: &Value,
    coerced_variables: &JsonMap,
) -> Option<i64> {
    match val {
        Value::Int(int_val) => int_val.try_to_i32().ok().map(i64::from),
        Value::Variable(var_name) => coerced_variables
            .get(var_name.as_str())
            .and_then(JsonValue::as_i64),
        _ => None,
    }
}

/// Extracted `TraverseInput` bounds (`maxDepth` and `first`) for a `GapQuery.traverse` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraverseBounds {
    /// Validated `maxDepth` in `1..=min(16, limits.traverse_max_depth)`.
    pub max_depth: u32,
    /// Validated `first` in `1..=1_000` (default `100`).
    pub first: u32,
}

/// Extracts and validates `TraverseInput.maxDepth` (`1..=min(16, limits.traverse_max_depth)`) and
/// `TraverseInput.first` (`1..=1_000`) on a `GapQuery.traverse` field call (`GQL-040`).
pub fn extract_and_check_traverse_bounds(
    field: &apollo_compiler::executable::Field,
    coerced_variables: &JsonMap,
    limits: &LimitsConfig,
) -> GapResult<TraverseBounds> {
    let max_depth_cap = u32::from(limits.traverse_max_depth).min(HARD_MAX_TRAVERSE_DEPTH);
    let mut raw_max_depth: Option<i64> = None;
    let mut raw_first: Option<i64> = None;

    if let Some(input_arg) = field.arguments.iter().find(|a| a.name.as_str() == "input") {
        match &*input_arg.value {
            Value::Object(entries) => {
                for (k, v) in entries {
                    if k.as_str() == "maxDepth" {
                        raw_max_depth = extract_i64_from_ast_or_vars(v, coerced_variables);
                    } else if k.as_str() == "first" {
                        raw_first = extract_i64_from_ast_or_vars(v, coerced_variables);
                    }
                }
            }
            Value::Variable(var_name) => {
                if let Some(obj) = coerced_variables
                    .get(var_name.as_str())
                    .and_then(JsonValue::as_object)
                {
                    if let Some(md) = obj.get("maxDepth").and_then(JsonValue::as_i64) {
                        raw_max_depth = Some(md);
                    }
                    if let Some(f) = obj.get("first").and_then(JsonValue::as_i64) {
                        raw_first = Some(f);
                    }
                }
            }
            _ => {}
        }
    }

    let max_depth_val = raw_max_depth.unwrap_or(1);
    if max_depth_val < 1 {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            format!(
                "traverse.maxDepth {max_depth_val} is below minimum 1 (maximum {max_depth_cap})"
            ),
        ));
    }
    let max_depth_u64 = u64::try_from(max_depth_val).unwrap_or(u64::MAX);
    if max_depth_u64 > u64::from(max_depth_cap) {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            format!("traverse.maxDepth {max_depth_u64} exceeds maximum {max_depth_cap}"),
        ));
    }

    let first_val = raw_first.unwrap_or(100);
    if first_val < 1 {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!(
                "traverse.first {first_val} is below minimum 1 (maximum {HARD_MAX_TRAVERSE_FIRST})"
            ),
        ));
    }
    let first_u64 = u64::try_from(first_val).unwrap_or(u64::MAX);
    if first_u64 > u64::from(HARD_MAX_TRAVERSE_FIRST) {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("traverse.first {first_u64} exceeds maximum {HARD_MAX_TRAVERSE_FIRST}"),
        ));
    }

    Ok(TraverseBounds {
        max_depth: u32::try_from(max_depth_u64).unwrap_or(max_depth_cap),
        first: u32::try_from(first_u64).unwrap_or(HARD_MAX_TRAVERSE_FIRST),
    })
}

fn check_traverse_limits_in_selections(
    doc: &apollo_compiler::ExecutableDocument,
    parent_type: &str,
    selections: &[apollo_compiler::executable::Selection],
    coerced_variables: &JsonMap,
    limits: &LimitsConfig,
    visited_fragments: &mut HashSet<(Name, String)>,
) -> GapResult<()> {
    for sel in selections {
        match sel {
            apollo_compiler::executable::Selection::Field(field) => {
                if parent_type == "GapQuery" && field.name.as_str() == "traverse" {
                    let _ = extract_and_check_traverse_bounds(field, coerced_variables, limits)?;
                }
                let next_parent = field.definition.ty.inner_named_type().as_str();
                check_traverse_limits_in_selections(
                    doc,
                    next_parent,
                    &field.selection_set.selections,
                    coerced_variables,
                    limits,
                    visited_fragments,
                )?;
            }
            apollo_compiler::executable::Selection::InlineFragment(inline) => {
                let next_parent = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, Name::as_str);
                check_traverse_limits_in_selections(
                    doc,
                    next_parent,
                    &inline.selection_set.selections,
                    coerced_variables,
                    limits,
                    visited_fragments,
                )?;
            }
            apollo_compiler::executable::Selection::FragmentSpread(spread) => {
                if let Some(frag) = doc.fragments.get(&spread.fragment_name) {
                    let next_parent = frag.type_condition().as_str();
                    let key = (spread.fragment_name.clone(), next_parent.to_owned());
                    if visited_fragments.insert(key) {
                        check_traverse_limits_in_selections(
                            doc,
                            next_parent,
                            &frag.selection_set.selections,
                            coerced_variables,
                            limits,
                            visited_fragments,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Computes and enforces all structural document limits (`max_variables`, `max_root_fields`,
/// `max_aliases`, `max_selection_depth`, and `GQL-040` `traverse` bounds) on a
/// [`ValidatedOperation`] before any resolution work, resolving embedded `persistedOperationId`
/// pipeline/task steps when `persisted_store` is supplied (`spec/02-gap-ql.md` §§8, 10).
pub fn enforce_operation_limits_with_store(
    validated: &ValidatedOperation,
    body_bytes: usize,
    provided_variables_len: usize,
    limits: &LimitsConfig,
    persisted_store: Option<&dyn crate::persisted::PersistedOperationStore>,
) -> GapResult<DocumentMetrics> {
    check_request_body_size_len(body_bytes, limits)?;
    check_variable_map_size(provided_variables_len, limits)?;

    let Some(op) = validated.operation() else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "validated operation handle is missing target operation",
        ));
    };

    let declared_vars = op.variables.len() as u64;
    let variables_count = declared_vars.max(provided_variables_len as u64);
    let max_vars = u64::from(limits.max_variables);
    if variables_count > max_vars {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("variables count {variables_count} exceeds maximum {max_vars}"),
        ));
    }

    let root_fields = count_root_fields_exec(
        &validated.document,
        &op.selection_set.selections,
        &mut HashSet::new(),
        &mut HashMap::new(),
    );
    let max_roots = u64::from(limits.max_root_fields);
    if root_fields > max_roots {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("root field count {root_fields} exceeds maximum {max_roots}"),
        ));
    }

    let expanded_aliases = count_expanded_aliases_exec(
        &validated.document,
        &op.selection_set.selections,
        &mut HashSet::new(),
        &mut HashMap::new(),
    );
    let max_aliases = u64::from(limits.max_aliases);
    if expanded_aliases > max_aliases {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("alias count {expanded_aliases} exceeds maximum {max_aliases}"),
        ));
    }

    let expanded_fields = count_expanded_fields_exec(
        &validated.document,
        &op.selection_set.selections,
        &mut HashSet::new(),
        &mut HashMap::new(),
    );
    let expanded_cap = MAX_EXPANDED_FIELDS
        .max(u64::from(limits.max_root_fields))
        .max(u64::from(limits.max_aliases));
    if expanded_fields > expanded_cap {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("expanded field count {expanded_fields} exceeds maximum {expanded_cap}"),
        ));
    }

    let selection_depth = max_selection_depth_exec(
        &validated.document,
        &op.selection_set.selections,
        &mut HashSet::new(),
        &mut HashMap::new(),
    );
    let max_depth = u64::from(limits.max_selection_depth);
    if selection_depth > max_depth {
        return Err(GapError::new(
            ErrorCode::DepthExceeded,
            format!("selection depth {selection_depth} exceeds maximum {max_depth}"),
        ));
    }

    let mut visited_frags = HashSet::new();
    check_traverse_limits_in_selections(
        &validated.document,
        op.object_type().as_str(),
        &op.selection_set.selections,
        &validated.coerced_variables,
        limits,
        &mut visited_frags,
    )?;

    crate::pipeline::check_pipeline_ast_limits_in_op_with_vars(
        &validated.document,
        op,
        Some(&*validated.coerced_variables),
        persisted_store,
        limits,
    )?;

    Ok(DocumentMetrics {
        body_bytes,
        variables_count,
        root_fields,
        aliases: expanded_aliases,
        selection_depth,
    })
}

/// Computes and enforces all structural document limits (`max_variables`, `max_root_fields`,
/// `max_aliases`, `max_selection_depth`, and `GQL-040` `traverse` bounds) on a
/// [`ValidatedOperation`] before any resolution work (`spec/02-gap-ql.md` §§8, 10).
pub fn enforce_operation_limits(
    validated: &ValidatedOperation,
    body_bytes: usize,
    provided_variables_len: usize,
    limits: &LimitsConfig,
) -> GapResult<DocumentMetrics> {
    enforce_operation_limits_with_store(validated, body_bytes, provided_variables_len, limits, None)
}

fn check_request_body_size_len(body_bytes: usize, limits: &LimitsConfig) -> GapResult<()> {
    let actual = body_bytes as u64;
    let max = limits.max_request_body_bytes;
    if actual > max {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!("request body size {actual} bytes exceeds maximum {max} bytes (HTTP 413)"),
        ));
    }
    Ok(())
}
