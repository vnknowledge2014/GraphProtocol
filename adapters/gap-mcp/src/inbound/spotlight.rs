//! Untrusted branch output spotlighting (`CMP-007`, `SEC-083`).

use std::collections::{HashMap, HashSet};

use apollo_compiler::schema::ExtendedType;
use gap_core::snapshot::{FieldCoordinate, Snapshot, TrustTier};
use serde_json::{Map, Value, json};

use super::FacadeConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AliasCandidate {
    pub(crate) type_conditions: Vec<String>,
    pub(crate) field_name: String,
}

pub(crate) type AliasMap = HashMap<String, Vec<AliasCandidate>>;

fn type_matches_runtime(snapshot: &Snapshot, runtime_ty: &str, type_cond: &str) -> bool {
    if runtime_ty == type_cond {
        return true;
    }
    match snapshot.schema.types.get(type_cond) {
        Some(ExtendedType::Interface(_)) => {
            let mut queue: Vec<&str> = match snapshot.schema.types.get(runtime_ty) {
                Some(ExtendedType::Object(obj)) => obj
                    .implements_interfaces
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                Some(ExtendedType::Interface(iface)) => iface
                    .implements_interfaces
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                _ => return false,
            };
            let mut seen = HashSet::new();
            while let Some(iface_name) = queue.pop() {
                if iface_name == type_cond {
                    return true;
                }
                if seen.insert(iface_name)
                    && let Some(ExtendedType::Interface(iface)) =
                        snapshot.schema.types.get(iface_name)
                {
                    for parent_iface in &iface.implements_interfaces {
                        queue.push(parent_iface.name.as_str());
                    }
                }
            }
            false
        }
        Some(ExtendedType::Union(u)) => u.members.iter().any(|m| m.name.as_str() == runtime_ty),
        _ => false,
    }
}

fn matching_schema_fields_for_type(
    snapshot: &Snapshot,
    runtime_ty: &str,
    alias_to_field: &AliasMap,
    alias_path: &str,
    response_key: &str,
) -> Vec<String> {
    let Some(cands) = alias_to_field.get(alias_path) else {
        return vec![response_key.to_owned()];
    };
    if cands.is_empty() {
        return vec![response_key.to_owned()];
    }
    let mut out = Vec::new();
    for cand in cands {
        if cand
            .type_conditions
            .iter()
            .all(|tc| type_matches_runtime(snapshot, runtime_ty, tc))
            && !out.contains(&cand.field_name)
        {
            out.push(cand.field_name.clone());
        }
    }
    out
}

fn schema_field_child_types(
    snapshot: &Snapshot,
    parent_type: &str,
    field_name: &str,
) -> Vec<String> {
    let Some(ty) = snapshot.schema.types.get(parent_type) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut push_unique = |name: String| {
        if !out.contains(&name) {
            out.push(name);
        }
    };
    match ty {
        ExtendedType::Object(obj) => {
            if let Some(c) = obj.fields.get(field_name) {
                push_unique(c.ty.inner_named_type().as_str().to_owned());
            }
        }
        ExtendedType::Interface(iface) => {
            if let Some(fd) = iface.fields.get(field_name) {
                push_unique(fd.ty.inner_named_type().as_str().to_owned());
            }
            for ext in snapshot.schema.types.values() {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|i| i.name.as_str() == parent_type)
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    push_unique(fd.ty.inner_named_type().as_str().to_owned());
                }
            }
        }
        ExtendedType::Union(u) => {
            for member in &u.members {
                if let Some(ExtendedType::Object(obj)) =
                    snapshot.schema.types.get(member.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    push_unique(fd.ty.inner_named_type().as_str().to_owned());
                }
            }
        }
        _ => {}
    }
    out
}

fn expand_abstract_types(snapshot: &Snapshot, ty_name: &str) -> Vec<String> {
    match snapshot.schema.types.get(ty_name) {
        Some(ExtendedType::Union(u)) => {
            let mut out = Vec::with_capacity(u.members.len());
            for member in &u.members {
                let name = member.name.as_str().to_owned();
                if !out.contains(&name) {
                    out.push(name);
                }
            }
            out
        }
        Some(ExtendedType::Interface(_)) => {
            let mut out = vec![ty_name.to_owned()];
            let mut matching_ifaces = vec![ty_name.to_owned()];
            let mut idx = 0_usize;
            while idx < matching_ifaces.len() {
                let cur_iface = matching_ifaces[idx].clone();
                idx += 1;
                for (name, ext) in &snapshot.schema.types {
                    if let ExtendedType::Interface(sub_iface) = ext
                        && sub_iface
                            .implements_interfaces
                            .iter()
                            .any(|i| i.name.as_str() == cur_iface)
                    {
                        let s = name.as_str().to_owned();
                        if !matching_ifaces.contains(&s) {
                            matching_ifaces.push(s.clone());
                            if !out.contains(&s) {
                                out.push(s);
                            }
                        }
                    }
                }
            }
            for (name, ext) in &snapshot.schema.types {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|i| matching_ifaces.iter().any(|mi| mi == i.name.as_str()))
                {
                    let s = name.as_str().to_owned();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            out
        }
        _ => vec![ty_name.to_owned()],
    }
}

fn candidate_object_types(
    snapshot: &Snapshot,
    parent_type: &str,
    obj: &Map<String, Value>,
    alias_prefix: &str,
    alias_to_field: &AliasMap,
) -> Vec<String> {
    if let Some(tn) = find_all_aliased_fields(obj, alias_prefix, alias_to_field, "__typename")
        .into_iter()
        .find_map(|(_, tn_val)| tn_val.as_str())
        && snapshot.schema.types.contains_key(tn)
        && type_matches_runtime(snapshot, tn, parent_type)
    {
        return vec![tn.to_owned()];
    }
    match snapshot.schema.types.get(parent_type) {
        Some(ExtendedType::Union(u)) => u
            .members
            .iter()
            .map(|m| m.name.as_str().to_owned())
            .collect(),
        Some(ExtendedType::Interface(_)) => {
            let mut out = vec![parent_type.to_owned()];
            for (ty_name, ext) in &snapshot.schema.types {
                if let ExtendedType::Object(o) = ext
                    && o.implements_interfaces
                        .iter()
                        .any(|i| i.name.as_str() == parent_type)
                {
                    out.push(ty_name.as_str().to_owned());
                }
            }
            out
        }
        _ => vec![parent_type.to_owned()],
    }
}

struct McpSpotlightCtx<'a> {
    config: &'a FacadeConfig,
    snapshot: &'a Snapshot,
    alias_to_field: &'a AliasMap,
}

fn resolve_field_branch_trust(
    snapshot: &Snapshot,
    parent_type: &str,
    schema_field: &str,
) -> Option<(String, String, TrustTier)> {
    if let Some(edge) = snapshot.joins.lookup(parent_type, schema_field) {
        let rhs_branch_id = edge.target_operation.branch();
        if let Some(bd) = snapshot.branches.values().find(|bd| bd.id == rhs_branch_id) {
            return Some((
                bd.id.as_str().to_owned(),
                edge.target_operation.name().to_owned(),
                bd.trust,
            ));
        }
        return Some((
            rhs_branch_id.as_str().to_owned(),
            edge.target_operation.name().to_owned(),
            TrustTier::T2,
        ));
    }
    let coord = FieldCoordinate::new(parent_type, schema_field);
    if let Some(uid) = snapshot.ownership.owner(&coord)
        && let Some(branch) = snapshot.branches.get(&uid)
    {
        return Some((
            branch.id.as_str().to_owned(),
            schema_field.to_owned(),
            branch.trust,
        ));
    }
    if let Some(ExtendedType::Object(obj)) = snapshot.schema.types.get(parent_type) {
        let mut queue: Vec<&str> = obj
            .implements_interfaces
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        let mut seen = HashSet::new();
        while let Some(iface_name) = queue.pop() {
            if !seen.insert(iface_name) {
                continue;
            }
            if let Some(uid) = snapshot
                .ownership
                .owner(&FieldCoordinate::new(iface_name, schema_field))
                && let Some(branch) = snapshot.branches.get(&uid)
            {
                return Some((
                    branch.id.as_str().to_owned(),
                    schema_field.to_owned(),
                    branch.trust,
                ));
            }
            if let Some(ExtendedType::Interface(iface)) = snapshot.schema.types.get(iface_name) {
                for parent_iface in &iface.implements_interfaces {
                    queue.push(parent_iface.name.as_str());
                }
            }
        }
    }
    None
}

fn collect_nested_provenance(
    sctx: &McpSpotlightCtx<'_>,
    parent_type: &str,
    alias_prefix: &str,
    render_prefix: &str,
    val: &Value,
    provenance: &mut Vec<SpotlightProvenance>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    match val {
        Value::Object(map) => {
            let candidates = candidate_object_types(
                sctx.snapshot,
                parent_type,
                map,
                alias_prefix,
                sctx.alias_to_field,
            );
            for (k, v) in map {
                let alias_path = join_path(alias_prefix, k);
                let render_path = join_path(render_prefix, k);
                let mut best_trust: Option<(String, String, TrustTier)> = None;
                let mut child_types: Vec<String> = Vec::new();
                for ty in &candidates {
                    for schema_field in matching_schema_fields_for_type(
                        sctx.snapshot,
                        ty,
                        sctx.alias_to_field,
                        &alias_path,
                        k,
                    ) {
                        if schema_field == "__typename" {
                            continue;
                        }
                        if let Some(cand) =
                            resolve_field_branch_trust(sctx.snapshot, ty, &schema_field)
                            && best_trust
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                        {
                            best_trust = Some(cand);
                        }
                        for child_ty in schema_field_child_types(sctx.snapshot, ty, &schema_field) {
                            if !child_types.contains(&child_ty) {
                                child_types.push(child_ty);
                            }
                        }
                    }
                }
                if let Some((branch_id, op_name, trust)) = best_trust
                    && should_spotlight(sctx.config, trust)
                {
                    let should_update = wrapped_paths
                        .get(&render_path)
                        .is_none_or(|(_, _, prev)| trust_rank(trust) > trust_rank(*prev));
                    if should_update {
                        if let Some(existing) =
                            provenance.iter_mut().find(|p| p.field == render_path)
                        {
                            existing.branch = branch_id.clone();
                            existing.trust = trust;
                        } else {
                            provenance.push(SpotlightProvenance {
                                field: render_path.clone(),
                                branch: branch_id.clone(),
                                trust,
                            });
                        }
                        wrapped_paths.insert(render_path, (branch_id, op_name, trust));
                    }
                    continue;
                }
                for child_ty in child_types {
                    collect_nested_provenance(
                        sctx,
                        &child_ty,
                        &alias_path,
                        &render_path,
                        v,
                        provenance,
                        wrapped_paths,
                    );
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let item_render = format!("{render_prefix}[{idx}]");
                collect_nested_provenance(
                    sctx,
                    parent_type,
                    alias_prefix,
                    &item_render,
                    item,
                    provenance,
                    wrapped_paths,
                );
            }
        }
        _ => {}
    }
}

fn render_spotlight_value(
    val: &Value,
    path: &str,
    wrapped_paths: &HashMap<String, (String, String, TrustTier)>,
) -> String {
    if let Some((branch_id, op_name, _)) = wrapped_paths.get(path) {
        let val_json = serde_json::to_string(val).unwrap_or_else(|_| "null".to_owned());
        let escaped = escape_spotlight_tags(&val_json);
        let source = if op_name.is_empty() {
            branch_id.clone()
        } else {
            format!("{branch_id}/{op_name}")
        };
        return format!("<gap:untrusted source=\"{source}\">{escaped}</gap:untrusted>");
    }
    match val {
        Value::Object(map) => {
            let mut parts = Vec::with_capacity(map.len());
            for (k, v) in map {
                let key_json = escape_spotlight_tags(
                    &serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_owned()),
                );
                let next_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let rendered = render_spotlight_value(v, &next_path, wrapped_paths);
                parts.push(format!("{key_json}:{rendered}"));
            }
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let rendered: Vec<String> = items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let indexed = format!("{path}[{idx}]");
                    let dot_prefix = format!("{indexed}.");
                    let bracket_prefix = format!("{indexed}[");
                    let use_indexed = wrapped_paths.contains_key(&indexed)
                        || wrapped_paths
                            .keys()
                            .any(|k| k.starts_with(&dot_prefix) || k.starts_with(&bracket_prefix));
                    let child_path = if use_indexed { indexed.as_str() } else { path };
                    render_spotlight_value(item, child_path, wrapped_paths)
                })
                .collect();
            format!("[{}]", rendered.join(","))
        }
        other => escape_spotlight_tags(
            &serde_json::to_string(other).unwrap_or_else(|_| "null".to_owned()),
        ),
    }
}

/// Provenance record emitted in `extensions.gap.provenance` for each spotlighted root field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpotlightProvenance {
    pub(crate) field: String,
    pub(crate) branch: String,
    pub(crate) trust: TrustTier,
}

impl SpotlightProvenance {
    pub(crate) fn to_json(&self) -> Value {
        let trust_str = match self.trust {
            TrustTier::T0 => "T0",
            TrustTier::T1 => "T1",
            TrustTier::T2 => "T2",
        };
        json!({
            "field": self.field,
            "branch": self.branch,
            "trust": trust_str,
        })
    }
}

/// Escapes any case-insensitive `<gap:untrusted` or `</gap:untrusted` prefix inside `raw`
/// so untrusted payloads can never forge an opening or closing spotlight delimiter (`SEC-083`).
pub(crate) fn escape_spotlight_tags(raw: &str) -> String {
    const OPEN_PREFIX: &[u8] = b"<gap:untrusted";
    const CLOSE_PREFIX: &[u8] = b"</gap:untrusted";

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0_usize;
    let mut last_flushed = 0_usize;

    while cursor < bytes.len() {
        if bytes[cursor] == b'<' {
            let tail = &bytes[cursor..];
            let matches_open = tail.len() >= OPEN_PREFIX.len()
                && tail[..OPEN_PREFIX.len()].eq_ignore_ascii_case(OPEN_PREFIX);
            let matches_close = tail.len() >= CLOSE_PREFIX.len()
                && tail[..CLOSE_PREFIX.len()].eq_ignore_ascii_case(CLOSE_PREFIX);
            if matches_open || matches_close {
                out.push_str(&raw[last_flushed..cursor]);
                out.push_str("\\u003c");
                cursor += 1;
                last_flushed = cursor;
                continue;
            }
        }
        cursor += 1;
    }

    if last_flushed < raw.len() {
        out.push_str(&raw[last_flushed..]);
    }
    out
}

fn should_spotlight(config: &FacadeConfig, trust: TrustTier) -> bool {
    if !config.spotlight {
        return false;
    }
    match trust {
        TrustTier::T2 => true,
        TrustTier::T1 => config.spotlight_t1,
        TrustTier::T0 => false,
    }
}

fn trust_rank(trust: TrustTier) -> u8 {
    match trust {
        TrustTier::T0 => 0,
        TrustTier::T1 => 1,
        TrustTier::T2 => 2,
    }
}

fn parse_trust_str(raw: &str) -> TrustTier {
    match raw {
        "T2" => TrustTier::T2,
        "T1" => TrustTier::T1,
        _ => TrustTier::T0,
    }
}

struct StepProvenanceIndex {
    by_id: HashMap<String, (String, String, TrustTier)>,
    ordered: Vec<(String, String, TrustTier)>,
}

fn join_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

fn extract_step_provenance(structured_content: &Map<String, Value>) -> StepProvenanceIndex {
    let mut by_id: HashMap<String, (String, String, TrustTier)> = HashMap::new();
    let mut ordered_ids: Vec<String> = Vec::new();
    let prov_val = structured_content
        .get("extensions")
        .and_then(|e| e.get("gap"))
        .and_then(|g| g.get("provenance"));
    let Some(items) = prov_val.and_then(Value::as_array).or_else(|| {
        prov_val
            .and_then(|p| p.get("steps"))
            .and_then(Value::as_array)
    }) else {
        return StepProvenanceIndex {
            by_id,
            ordered: Vec::new(),
        };
    };
    for item in items {
        let Some(step_id) = item.get("stepId").and_then(Value::as_str) else {
            continue;
        };
        let Some(branch) = item.get("branch").and_then(Value::as_str) else {
            continue;
        };
        let operation = item
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or(branch);
        let trust = item
            .get("trust")
            .and_then(Value::as_str)
            .map_or(TrustTier::T0, parse_trust_str);
        if !by_id.contains_key(step_id) {
            ordered_ids.push(step_id.to_owned());
        }
        let replace = by_id
            .get(step_id)
            .is_none_or(|(_, _, prev)| trust_rank(trust) > trust_rank(*prev));
        if replace {
            by_id.insert(
                step_id.to_owned(),
                (branch.to_owned(), operation.to_owned(), trust),
            );
        }
    }
    let ordered = ordered_ids
        .into_iter()
        .filter_map(|id| by_id.get(&id).cloned())
        .collect();
    StepProvenanceIndex { by_id, ordered }
}

fn infer_payload_provenance_from_snapshot(
    snapshot: &Snapshot,
    payload: &Value,
) -> Option<(String, String, TrustTier)> {
    match payload {
        Value::Object(map) => {
            let mut best: Option<(String, String, TrustTier)> = None;
            for k in map.keys() {
                for parent_ty in ["Query", "Mutation"] {
                    let coord = FieldCoordinate::new(parent_ty, k.as_str());
                    if let Some(uid) = snapshot.ownership.owner(&coord)
                        && let Some(branch) = snapshot.branches.get(&uid)
                        && best
                            .as_ref()
                            .is_none_or(|(_, _, prev)| trust_rank(branch.trust) > trust_rank(*prev))
                    {
                        best = Some((branch.id.as_str().to_owned(), k.clone(), branch.trust));
                    }
                }
            }
            best
        }
        Value::Array(items) => {
            let mut best: Option<(String, String, TrustTier)> = None;
            for item in items {
                if let Some(cand) = infer_payload_provenance_from_snapshot(snapshot, item)
                    && best
                        .as_ref()
                        .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                {
                    best = Some(cand);
                }
            }
            best
        }
        _ => None,
    }
}

fn find_all_aliased_fields<'a>(
    obj: &'a Map<String, Value>,
    alias_prefix: &str,
    alias_to_field: &AliasMap,
    target: &str,
) -> Vec<(&'a str, &'a Value)> {
    let mut matches = Vec::new();
    for (k, v) in obj {
        let path = join_path(alias_prefix, k);
        let matched = match alias_to_field.get(&path) {
            Some(cands) if !cands.is_empty() => {
                if target == "__typename" {
                    cands.iter().all(|c| c.field_name == "__typename")
                } else {
                    cands.iter().any(|c| c.field_name == target)
                }
            }
            _ => k == target,
        };
        if matched {
            matches.push((k.as_str(), v));
        }
    }
    matches
}

fn highest_untrusted_step_provenance(
    config: &FacadeConfig,
    step_prov_by_id: &HashMap<String, (String, String, TrustTier)>,
) -> Option<(String, String, TrustTier)> {
    let mut best: Option<(String, String, TrustTier)> = None;
    for entry in step_prov_by_id.values() {
        if should_spotlight(config, entry.2)
            && best
                .as_ref()
                .is_none_or(|(_, _, prev)| trust_rank(entry.2) > trust_rank(*prev))
        {
            best = Some(entry.clone());
        }
    }
    best
}

fn error_obj_possibly_from_branch(obj: &Map<String, Value>) -> bool {
    let code = obj.get("code").and_then(Value::as_str).or_else(|| {
        obj.get("extensions")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
    });
    is_error_possibly_from_branch(code)
}

fn payload_has_branch_error_code(payload: &Value) -> bool {
    match payload {
        Value::Object(obj) => error_obj_possibly_from_branch(obj),
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_object().is_some_and(error_obj_possibly_from_branch)),
        _ => false,
    }
}

fn step_error_item_matches_top(eo: &Map<String, Value>, top_err: &Value) -> bool {
    let Some(item_msg) = eo.get("message").and_then(Value::as_str) else {
        return false;
    };
    let Some(top_msg) = top_err.get("message").and_then(Value::as_str) else {
        return false;
    };
    if item_msg != top_msg {
        return false;
    }
    let item_code = eo.get("code").and_then(Value::as_str).or_else(|| {
        eo.get("extensions")
            .and_then(|ex| ex.get("code"))
            .and_then(Value::as_str)
    });
    let top_code = top_err.pointer("/extensions/code").and_then(Value::as_str);
    item_code.is_none() || top_code.is_none() || item_code == top_code
}

fn step_status_omission(
    step_obj: &Map<String, Value>,
    steps_alias_path: &str,
    alias_to_field: &AliasMap,
) -> (bool, bool) {
    let mut has_status_or_state = false;
    let mut is_omitted = false;
    for field in ["status", "state"] {
        for (_, sv) in find_all_aliased_fields(step_obj, steps_alias_path, alias_to_field, field) {
            if let Some(s) = sv.as_str() {
                has_status_or_state = true;
                if matches!(s, "SKIPPED" | "CANCELED" | "CANCELLED" | "REJECTED") {
                    is_omitted = true;
                }
            }
        }
    }
    (has_status_or_state, is_omitted)
}

fn build_non_skipped_step_index_map(
    steps: &[Value],
    steps_alias_path: &str,
    alias_to_field: &AliasMap,
) -> (bool, bool, Vec<Option<usize>>, usize) {
    let mut all_have_status_or_state = !steps.is_empty();
    let mut any_omitted = false;
    let mut non_skipped_indices: Vec<Option<usize>> = Vec::with_capacity(steps.len());
    let mut non_skipped_count = 0usize;
    for step in steps {
        let Some(step_obj) = step.as_object() else {
            all_have_status_or_state = false;
            non_skipped_indices.push(Some(non_skipped_count));
            non_skipped_count += 1;
            continue;
        };
        let (has_status, is_omitted) =
            step_status_omission(step_obj, steps_alias_path, alias_to_field);
        if !has_status {
            all_have_status_or_state = false;
        }
        if is_omitted {
            any_omitted = true;
            non_skipped_indices.push(None);
        } else {
            non_skipped_indices.push(Some(non_skipped_count));
            non_skipped_count += 1;
        }
    }
    (
        all_have_status_or_state,
        any_omitted,
        non_skipped_indices,
        non_skipped_count,
    )
}

fn lookup_steps_array_at_path<'a>(
    data_val: Option<&'a Value>,
    path_arr: &[Value],
    steps_seg_idx: usize,
) -> Option<(&'a [Value], String, bool)> {
    let mut cur = data_val?;
    let mut alias_path = String::new();
    let mut multi_node_array = false;
    for item in path_arr.iter().take(steps_seg_idx + 1) {
        match item {
            Value::String(seg) => {
                alias_path = join_path(&alias_path, seg);
                cur = cur.as_object()?.get(seg.as_str())?;
            }
            Value::Number(n) => {
                let idx = usize::try_from(n.as_u64()?).ok()?;
                let arr = cur.as_array()?;
                if arr.len() > 1 {
                    multi_node_array = true;
                }
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    cur.as_array()
        .map(|steps| (steps.as_slice(), alias_path, multi_node_array))
}

fn resolve_gap_step_provenance_at_index(
    data_val: Option<&Value>,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    path_arr: &[Value],
    steps_seg_idx: usize,
    step_idx: usize,
) -> Option<(String, String, TrustTier)> {
    let (steps, steps_alias_path, multi_node_array) =
        lookup_steps_array_at_path(data_val, path_arr, steps_seg_idx)?;
    let step_obj = steps.get(step_idx).and_then(Value::as_object)?;
    let step_id = find_all_aliased_fields(step_obj, &steps_alias_path, alias_to_field, "id")
        .into_iter()
        .find_map(|(_, v)| v.as_str());
    if let Some(id) = step_id {
        return step_prov.by_id.get(id).cloned();
    }
    if multi_node_array {
        return None;
    }
    let (all_have_status_or_state, any_omitted, non_skipped_indices, non_skipped_count) =
        build_non_skipped_step_index_map(steps, &steps_alias_path, alias_to_field);
    if !any_omitted && step_prov.ordered.len() == steps.len() {
        return step_prov.ordered.get(step_idx).cloned();
    }
    if all_have_status_or_state && non_skipped_count == step_prov.ordered.len() {
        return non_skipped_indices
            .get(step_idx)
            .copied()
            .flatten()
            .and_then(|ord_idx| step_prov.ordered.get(ord_idx).cloned());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_step_error_payload_provenance(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    payload: &Value,
) -> Option<(String, String, TrustTier)> {
    let items: Vec<&Map<String, Value>> = match payload {
        Value::Object(obj) => vec![obj],
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        _ => return None,
    };
    if items.is_empty() {
        return None;
    }
    let mut best: Option<(String, String, TrustTier)> = None;
    let mut resolved_any = false;
    let mut all_resolved = true;
    for eo in items {
        let mut item_resolved = false;
        if let Some(errs) = top_errors {
            for top_err in errs {
                if !step_error_item_matches_top(eo, top_err) {
                    continue;
                }
                let Some(path_arr) = top_err.get("path").and_then(Value::as_array) else {
                    continue;
                };
                if path_arr.is_empty() {
                    continue;
                }
                let mut top_resolved = false;
                for candidate_root in ["Query", "Mutation"] {
                    match resolve_error_path_trust(
                        config,
                        snapshot,
                        candidate_root,
                        alias_to_field,
                        step_prov,
                        data_val,
                        path_arr,
                    ) {
                        PathTrustOutcome::Untrusted(b, op, t) => {
                            top_resolved = true;
                            item_resolved = true;
                            resolved_any = true;
                            if best
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(t) > trust_rank(*prev))
                            {
                                best = Some((b, op, t));
                            }
                            break;
                        }
                        PathTrustOutcome::Safe => {
                            top_resolved = true;
                            item_resolved = true;
                        }
                        PathTrustOutcome::Unresolved => {}
                    }
                }
                if top_resolved && best.is_none() {
                    resolved_any = true;
                    let safe_info = path_arr
                        .first()
                        .and_then(Value::as_str)
                        .and_then(|seg| step_prov.by_id.get(seg).cloned())
                        .unwrap_or_else(|| (String::new(), String::new(), TrustTier::T0));
                    best = Some(safe_info);
                }
            }
        }
        if !item_resolved {
            let eo_code = eo.get("code").and_then(Value::as_str).or_else(|| {
                eo.get("extensions")
                    .and_then(|ex| ex.get("code"))
                    .and_then(Value::as_str)
            });
            if eo_code.is_some_and(|c| !is_error_possibly_from_branch(Some(c)))
                && let Some(msg) = eo.get("message").and_then(Value::as_str)
            {
                let mut matched_id: Option<(String, String, TrustTier)> = None;
                let mut multi = false;
                for (sid, info) in &step_prov.by_id {
                    let needle = format!("step `{sid}`");
                    if msg.contains(&needle) {
                        if matched_id.is_some() {
                            multi = true;
                            break;
                        }
                        matched_id = Some(info.clone());
                    }
                }
                if !multi && let Some(info) = matched_id {
                    item_resolved = true;
                    resolved_any = true;
                    if best
                        .as_ref()
                        .is_none_or(|(_, _, prev)| trust_rank(info.2) > trust_rank(*prev))
                    {
                        best = Some(info);
                    }
                }
            }
        }
        if !item_resolved {
            all_resolved = false;
        }
    }
    if best
        .as_ref()
        .is_some_and(|(_, _, t)| should_spotlight(config, *t))
    {
        return best;
    }
    if resolved_any && all_resolved {
        best
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_steps_provenance(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    alias_to_field: &AliasMap,
    steps_alias_path: &str,
    steps_render_path: &str,
    steps: &[Value],
    payload_keys: &[&str],
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    use_ordinal: bool,
    provenance_entries: &mut Vec<SpotlightProvenance>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    let (all_have_status_or_state, any_omitted, non_skipped_indices, non_skipped_count) =
        build_non_skipped_step_index_map(steps, steps_alias_path, alias_to_field);
    for (idx, step) in steps.iter().enumerate() {
        let Some(step_obj) = step.as_object() else {
            continue;
        };
        let step_id = find_all_aliased_fields(step_obj, steps_alias_path, alias_to_field, "id")
            .into_iter()
            .find_map(|(_, v)| v.as_str());
        for (k, payload) in step_obj {
            let field_alias_path = join_path(steps_alias_path, k);
            let matched_fields: Vec<&str> = match alias_to_field.get(&field_alias_path) {
                Some(cands) if !cands.is_empty() => cands
                    .iter()
                    .filter(|c| payload_keys.contains(&c.field_name.as_str()))
                    .map(|c| c.field_name.as_str())
                    .collect(),
                _ if payload_keys.contains(&k.as_str()) => vec![k.as_str()],
                _ => Vec::new(),
            };
            if matched_fields.is_empty() || payload.is_null() {
                continue;
            }
            let is_error_field = matched_fields
                .iter()
                .any(|f| matches!(*f, "error" | "errors"));
            if is_error_field && payload.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            let resolved = step_id
                .and_then(|id| step_prov.by_id.get(id).cloned())
                .or_else(|| infer_payload_provenance_from_snapshot(snapshot, payload))
                .or_else(|| {
                    if step_id.is_none() && is_error_field {
                        resolve_step_error_payload_provenance(
                            config,
                            snapshot,
                            alias_to_field,
                            step_prov,
                            data_val,
                            top_errors,
                            payload,
                        )
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if step_id.is_none() {
                        if step_prov.by_id.len() == 1 {
                            step_prov.by_id.values().next().cloned()
                        } else if use_ordinal
                            && !any_omitted
                            && step_prov.ordered.len() == steps.len()
                        {
                            step_prov.ordered.get(idx).cloned()
                        } else if use_ordinal
                            && all_have_status_or_state
                            && non_skipped_count == step_prov.ordered.len()
                        {
                            non_skipped_indices
                                .get(idx)
                                .copied()
                                .flatten()
                                .and_then(|ord_idx| step_prov.ordered.get(ord_idx).cloned())
                        } else {
                            highest_untrusted_step_provenance(config, &step_prov.by_id)
                        }
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if is_error_field && payload_has_branch_error_code(payload) {
                        snapshot_untrusted_source(config, snapshot)
                    } else {
                        None
                    }
                });
            let Some((branch, operation, trust)) = resolved else {
                continue;
            };
            if should_spotlight(config, trust) {
                let field_path = format!("{steps_render_path}[{idx}].{k}");
                provenance_entries.push(SpotlightProvenance {
                    field: field_path.clone(),
                    branch: branch.clone(),
                    trust,
                });
                wrapped_paths.insert(field_path, (branch, operation, trust));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_artifacts_provenance(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    alias_to_field: &AliasMap,
    artifacts_alias_path: &str,
    artifacts_render_path: &str,
    artifacts: &[Value],
    step_prov_by_id: &HashMap<String, (String, String, TrustTier)>,
    provenance_entries: &mut Vec<SpotlightProvenance>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    for (idx, art) in artifacts.iter().enumerate() {
        let Some(art_obj) = art.as_object() else {
            continue;
        };
        let is_vc_media =
            find_all_aliased_fields(art_obj, artifacts_alias_path, alias_to_field, "mediaType")
                .into_iter()
                .any(|(_, v)| v.as_str().is_some_and(super::result::is_vc_media_type));
        if is_vc_media {
            continue;
        }
        for (data_key, payload) in
            find_all_aliased_fields(art_obj, artifacts_alias_path, alias_to_field, "data")
        {
            if payload.is_null() || super::result::is_vc_artifact_payload(payload) {
                continue;
            }
            let resolved = infer_payload_provenance_from_snapshot(snapshot, payload)
                .filter(|(_, _, t)| should_spotlight(config, *t))
                .or_else(|| highest_untrusted_step_provenance(config, step_prov_by_id));
            let Some((branch, operation, trust)) = resolved else {
                continue;
            };
            if should_spotlight(config, trust) {
                let field_path = format!("{artifacts_render_path}[{idx}].{data_key}");
                provenance_entries.push(SpotlightProvenance {
                    field: field_path.clone(),
                    branch: branch.clone(),
                    trust,
                });
                wrapped_paths.insert(field_path, (branch, operation, trust));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_task_object_provenance(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    alias_to_field: &AliasMap,
    task_alias_path: &str,
    task_render_path: &str,
    task_obj: &Map<String, Value>,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    use_ordinal: bool,
    provenance_entries: &mut Vec<SpotlightProvenance>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    for (steps_key, steps_val) in
        find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, "steps")
    {
        if let Some(steps) = steps_val.as_array() {
            collect_steps_provenance(
                config,
                snapshot,
                alias_to_field,
                &join_path(task_alias_path, steps_key),
                &join_path(task_render_path, steps_key),
                steps,
                &["result", "data", "error", "errors"],
                step_prov,
                data_val,
                top_errors,
                use_ordinal,
                provenance_entries,
                wrapped_paths,
            );
        }
    }
    for err_field in ["error", "errors"] {
        for (err_key, err_val) in
            find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, err_field)
        {
            if !err_val.is_null()
                && let Some((branch, operation, trust)) =
                    highest_untrusted_step_provenance(config, &step_prov.by_id).or_else(|| {
                        if step_prov.by_id.is_empty() && payload_has_branch_error_code(err_val) {
                            snapshot_untrusted_source(config, snapshot)
                        } else {
                            None
                        }
                    })
                && should_spotlight(config, trust)
            {
                let field_path = join_path(task_render_path, err_key);
                provenance_entries.push(SpotlightProvenance {
                    field: field_path.clone(),
                    branch: branch.clone(),
                    trust,
                });
                wrapped_paths.insert(field_path, (branch, operation, trust));
            }
        }
    }
    for (art_key, art_val) in
        find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, "artifacts")
    {
        if let Some(artifacts) = art_val.as_array() {
            collect_artifacts_provenance(
                config,
                snapshot,
                alias_to_field,
                &join_path(task_alias_path, art_key),
                &join_path(task_render_path, art_key),
                artifacts,
                &step_prov.by_id,
                provenance_entries,
                wrapped_paths,
            );
        }
    }
    for (pr_key, pr_val) in
        find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, "pipelineResult")
    {
        if let Some(pr_obj) = pr_val.as_object() {
            let pr_alias_path = join_path(task_alias_path, pr_key);
            let pr_render_path = join_path(task_render_path, pr_key);
            for (steps_key, steps_val) in
                find_all_aliased_fields(pr_obj, &pr_alias_path, alias_to_field, "steps")
            {
                if let Some(steps) = steps_val.as_array() {
                    collect_steps_provenance(
                        config,
                        snapshot,
                        alias_to_field,
                        &join_path(&pr_alias_path, steps_key),
                        &join_path(&pr_render_path, steps_key),
                        steps,
                        &["data", "error", "errors"],
                        step_prov,
                        data_val,
                        top_errors,
                        use_ordinal,
                        provenance_entries,
                        wrapped_paths,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_gap_builtin_step_provenance(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    alias_to_field: &AliasMap,
    gap_key: &str,
    gap_val: &Value,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    provenance_entries: &mut Vec<SpotlightProvenance>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    let Some(gap_map) = gap_val.as_object() else {
        return;
    };
    for (sub_key, sub_val) in gap_map {
        let alias_path = join_path(gap_key, sub_key);
        let sub_fields: Vec<&str> = match alias_to_field.get(&alias_path) {
            Some(cands) if !cands.is_empty() => {
                cands.iter().map(|c| c.field_name.as_str()).collect()
            }
            _ => vec![sub_key.as_str()],
        };
        for sub_field in sub_fields {
            match sub_field {
                "pipeline" | "runPipeline" => {
                    if let Some(sub_obj) = sub_val.as_object() {
                        for (steps_key, steps_val) in
                            find_all_aliased_fields(sub_obj, &alias_path, alias_to_field, "steps")
                        {
                            if let Some(steps) = steps_val.as_array() {
                                let steps_path = format!("{alias_path}.{steps_key}");
                                collect_steps_provenance(
                                    config,
                                    snapshot,
                                    alias_to_field,
                                    &steps_path,
                                    &steps_path,
                                    steps,
                                    &["data", "error", "errors"],
                                    step_prov,
                                    data_val,
                                    top_errors,
                                    true,
                                    provenance_entries,
                                    wrapped_paths,
                                );
                            }
                        }
                    }
                }
                "submitTask" | "task" | "cancelTask" | "decideApproval" => {
                    if let Some(task_obj) = sub_val.as_object() {
                        collect_task_object_provenance(
                            config,
                            snapshot,
                            alias_to_field,
                            &alias_path,
                            &alias_path,
                            task_obj,
                            step_prov,
                            data_val,
                            top_errors,
                            true,
                            provenance_entries,
                            wrapped_paths,
                        );
                    }
                }
                "tasks" => {
                    if let Some(conn_obj) = sub_val.as_object() {
                        for (nodes_key, nodes_val) in
                            find_all_aliased_fields(conn_obj, &alias_path, alias_to_field, "nodes")
                        {
                            if let Some(nodes) = nodes_val.as_array() {
                                let nodes_alias_path = format!("{alias_path}.{nodes_key}");
                                let single_node = nodes.len() == 1;
                                for (idx, node) in nodes.iter().enumerate() {
                                    if let Some(task_obj) = node.as_object() {
                                        collect_task_object_provenance(
                                            config,
                                            snapshot,
                                            alias_to_field,
                                            &nodes_alias_path,
                                            &format!("{nodes_alias_path}[{idx}]"),
                                            task_obj,
                                            step_prov,
                                            data_val,
                                            top_errors,
                                            single_node,
                                            provenance_entries,
                                            wrapped_paths,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Spotlights `T2` (and `T1` when configured) task step/artifact/pipelineResult payloads inside a
/// `gap://task/{id}` resource JSON snapshot (`CMP-005`, `CMP-007`, `SEC-083`).
pub(crate) fn spotlight_task_resource_text(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    task_val: &Value,
    extensions: &Map<String, Value>,
) -> Option<String> {
    if !config.spotlight {
        return None;
    }
    let task_obj = task_val.as_object()?;
    let mut synthetic = Map::new();
    synthetic.insert("extensions".to_owned(), Value::Object(extensions.clone()));
    let step_prov = extract_step_provenance(&synthetic);
    let mut provenance_entries: Vec<SpotlightProvenance> = Vec::new();
    let mut wrapped_paths: HashMap<String, (String, String, TrustTier)> = HashMap::new();
    let empty_aliases = HashMap::new();
    collect_task_object_provenance(
        config,
        snapshot,
        &empty_aliases,
        "",
        "",
        task_obj,
        &step_prov,
        Some(task_val),
        None,
        true,
        &mut provenance_entries,
        &mut wrapped_paths,
    );
    if wrapped_paths.is_empty() {
        return None;
    }
    Some(render_spotlight_value(task_val, "", &wrapped_paths))
}

fn is_branch_originated_error_code(code: Option<&str>) -> bool {
    matches!(
        code,
        Some(
            "GAP_BRANCH_ERROR"
                | "GAP_BRANCH_TIMEOUT"
                | "GAP_BRANCH_UNAVAILABLE"
                | "GAP_BRANCH_QUARANTINED"
                | "GAP_BRANCH_DRIFT"
                | "GAP_PARTIAL_RESULT"
        )
    )
}

fn is_error_possibly_from_branch(code: Option<&str>) -> bool {
    is_branch_originated_error_code(code)
        || matches!(
            code,
            Some(
                "GAP_VALIDATION_ERROR"
                    | "GAP_FORBIDDEN"
                    | "GAP_UNAUTHENTICATED"
                    | "GAP_RATE_LIMITED"
                    | "GAP_CANCELLED"
                    | "GAP_UNSUPPORTED_FEATURE"
                    | "GAP_DRY_RUN_UNSUPPORTED"
                    | "GAP_IDEMPOTENCY_CONFLICT"
                    | "GAP_INTERNAL"
            )
        )
}

fn snapshot_untrusted_source(
    config: &FacadeConfig,
    snapshot: &Snapshot,
) -> Option<(String, String, TrustTier)> {
    let mut best_trust: Option<TrustTier> = None;
    let mut branches: Vec<String> = Vec::new();
    for branch in snapshot.branches.values() {
        if should_spotlight(config, branch.trust) {
            branches.push(branch.id.as_str().to_owned());
            if best_trust.is_none_or(|prev| trust_rank(branch.trust) > trust_rank(prev)) {
                best_trust = Some(branch.trust);
            }
        }
    }
    let trust = best_trust?;
    Some((branches.join(","), String::new(), trust))
}

fn scan_selected_field_branches(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    root_type_name: &str,
    alias_to_field: &AliasMap,
) -> (bool, bool, bool, Option<(String, String, TrustTier)>) {
    let mut touches_gap = false;
    let mut touches_gap_exec = false;
    let mut resolved_any = false;
    let mut best_untrusted: Option<(String, String, TrustTier)> = None;

    for alias_path in alias_to_field.keys() {
        let mut cur_types = expand_abstract_types(snapshot, root_type_name);
        let mut prefix = String::new();
        let mut under_gap = matches!(root_type_name, "GapQuery" | "GapMutation");
        for (idx, seg) in alias_path.split('.').enumerate() {
            prefix = join_path(&prefix, seg);
            let mut next_types: Vec<String> = Vec::new();
            let mut step_enters_gap = false;
            for ty in &cur_types {
                for sf in
                    matching_schema_fields_for_type(snapshot, ty, alias_to_field, &prefix, seg)
                {
                    if sf == "__typename" {
                        continue;
                    }
                    if idx == 0 && sf == "gap" {
                        touches_gap = true;
                        step_enters_gap = true;
                    }
                    if ((idx == 1 && under_gap)
                        || (idx == 0 && matches!(root_type_name, "GapQuery" | "GapMutation")))
                        && matches!(sf.as_str(), "pipeline" | "runPipeline" | "submitTask")
                    {
                        touches_gap_exec = true;
                    }
                    if let Some(cand) = resolve_field_branch_trust(snapshot, ty, &sf) {
                        resolved_any = true;
                        if should_spotlight(config, cand.2)
                            && best_untrusted
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                        {
                            best_untrusted = Some(cand);
                        }
                    }
                    for child_ty in schema_field_child_types(snapshot, ty, &sf) {
                        for expanded_ty in expand_abstract_types(snapshot, &child_ty) {
                            if !next_types.contains(&expanded_ty) {
                                next_types.push(expanded_ty);
                            }
                        }
                    }
                }
            }
            if step_enters_gap {
                under_gap = true;
            }
            cur_types = next_types;
        }
    }

    (touches_gap, touches_gap_exec, resolved_any, best_untrusted)
}

enum PathTrustOutcome {
    Untrusted(String, String, TrustTier),
    Safe,
    Unresolved,
}

fn resolve_error_path_trust(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    root_type_name: &str,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    path_arr: &[Value],
) -> PathTrustOutcome {
    let field_segs: Vec<&str> = path_arr.iter().filter_map(Value::as_str).collect();
    let Some(&first_seg) = field_segs.first() else {
        return PathTrustOutcome::Unresolved;
    };

    let first_fields = matching_schema_fields_for_type(
        snapshot,
        root_type_name,
        alias_to_field,
        first_seg,
        first_seg,
    );
    if first_fields.iter().any(|f| f == "gap")
        || matches!(root_type_name, "GapQuery" | "GapMutation")
    {
        let mut steps_seg_idx: Option<usize> = None;
        let mut step_idx: Option<usize> = None;
        let mut gap_alias_prefix = String::new();
        for (i, item) in path_arr.iter().enumerate() {
            if let Some(seg) = item.as_str() {
                gap_alias_prefix = join_path(&gap_alias_prefix, seg);
                let is_steps = match alias_to_field.get(&gap_alias_prefix) {
                    Some(cands) if !cands.is_empty() => {
                        cands.iter().any(|c| c.field_name == "steps")
                    }
                    _ => seg == "steps",
                };
                if is_steps && let Some(idx_u64) = path_arr.get(i + 1).and_then(Value::as_u64) {
                    steps_seg_idx = Some(i);
                    step_idx = usize::try_from(idx_u64).ok();
                    break;
                }
            }
        }
        if let (Some(seg_idx), Some(idx)) = (steps_seg_idx, step_idx)
            && let Some((b, op, t)) = resolve_gap_step_provenance_at_index(
                data_val,
                alias_to_field,
                step_prov,
                path_arr,
                seg_idx,
                idx,
            )
        {
            if should_spotlight(config, t) {
                return PathTrustOutcome::Untrusted(b, op, t);
            }
            return PathTrustOutcome::Safe;
        }
        if let Some((b, op, t)) = highest_untrusted_step_provenance(config, &step_prov.by_id) {
            return PathTrustOutcome::Untrusted(b, op, t);
        }
        return PathTrustOutcome::Unresolved;
    }

    if !alias_to_field.is_empty()
        && !step_prov.by_id.is_empty()
        && path_arr.len() == 1
        && !alias_to_field.contains_key(first_seg)
        && let Some((b, op, t)) = step_prov.by_id.get(first_seg)
    {
        if should_spotlight(config, *t) {
            return PathTrustOutcome::Untrusted(b.clone(), op.clone(), *t);
        }
        return PathTrustOutcome::Safe;
    }

    let mut cur_types = expand_abstract_types(snapshot, root_type_name);
    let mut alias_prefix = String::new();
    let mut any_resolved = false;
    let mut best_trust: Option<(String, String, TrustTier)> = None;
    let mut traversed_abstract = false;

    for seg in &field_segs {
        alias_prefix = join_path(&alias_prefix, seg);
        let mut next_types: Vec<String> = Vec::new();
        for ty in &cur_types {
            for sf in
                matching_schema_fields_for_type(snapshot, ty, alias_to_field, &alias_prefix, seg)
            {
                if sf == "__typename" {
                    continue;
                }
                if let Some(cand) = resolve_field_branch_trust(snapshot, ty, &sf) {
                    any_resolved = true;
                    if best_trust
                        .as_ref()
                        .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                    {
                        best_trust = Some(cand);
                    }
                }
                for child_ty in schema_field_child_types(snapshot, ty, &sf) {
                    if matches!(
                        snapshot.schema.types.get(child_ty.as_str()),
                        Some(ExtendedType::Union(_) | ExtendedType::Interface(_))
                    ) {
                        traversed_abstract = true;
                    }
                    for expanded_ty in expand_abstract_types(snapshot, &child_ty) {
                        if !next_types.contains(&expanded_ty) {
                            next_types.push(expanded_ty);
                        }
                    }
                }
            }
        }
        cur_types = next_types;
    }

    if traversed_abstract
        && best_trust
            .as_ref()
            .is_none_or(|(_, _, t)| !should_spotlight(config, *t))
    {
        let desc_prefix = format!("{alias_prefix}.");
        for sub_alias_path in alias_to_field.keys() {
            let Some(rel_path) = sub_alias_path.strip_prefix(&desc_prefix) else {
                continue;
            };
            let mut sub_types = cur_types.clone();
            let mut sub_prefix = alias_prefix.clone();
            for sub_seg in rel_path.split('.') {
                sub_prefix = join_path(&sub_prefix, sub_seg);
                let mut sub_next: Vec<String> = Vec::new();
                for ty in &sub_types {
                    for sf in matching_schema_fields_for_type(
                        snapshot,
                        ty,
                        alias_to_field,
                        &sub_prefix,
                        sub_seg,
                    ) {
                        if sf == "__typename" {
                            continue;
                        }
                        if let Some(cand) = resolve_field_branch_trust(snapshot, ty, &sf) {
                            any_resolved = true;
                            if best_trust
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                            {
                                best_trust = Some(cand);
                            }
                        }
                        for child_ty in schema_field_child_types(snapshot, ty, &sf) {
                            for expanded_ty in expand_abstract_types(snapshot, &child_ty) {
                                if !sub_next.contains(&expanded_ty) {
                                    sub_next.push(expanded_ty);
                                }
                            }
                        }
                    }
                }
                sub_types = sub_next;
            }
        }
    }

    if path_arr.len() == 1
        && let Some((sb, sop, st)) = step_prov.by_id.get(first_seg)
        && best_trust
            .as_ref()
            .is_none_or(|(_, _, prev)| trust_rank(*st) > trust_rank(*prev))
    {
        best_trust = Some((sb.clone(), sop.clone(), *st));
    }
    if let Some((b, op, t)) = best_trust {
        if should_spotlight(config, t) {
            return PathTrustOutcome::Untrusted(b, op, t);
        }
        return PathTrustOutcome::Safe;
    }
    if any_resolved {
        return PathTrustOutcome::Safe;
    }
    PathTrustOutcome::Unresolved
}

fn find_matching_step_error_provenance(
    config: &FacadeConfig,
    alias_to_field: &AliasMap,
    data_val: Option<&Value>,
    step_prov: &StepProvenanceIndex,
    err_val: &Value,
) -> Option<Option<(String, String, TrustTier)>> {
    let err_msg = err_val.get("message").and_then(Value::as_str);
    let err_code = err_val.pointer("/extensions/code").and_then(Value::as_str);

    if let Some(data_obj) = data_val.and_then(Value::as_object) {
        let mut stack: Vec<(&Map<String, Value>, String)> = vec![(data_obj, String::new())];
        while let Some((obj, prefix)) = stack.pop() {
            for (k, v) in obj {
                let next_prefix = join_path(&prefix, k);
                if super::result::path_matches_field(alias_to_field, &next_prefix, k, "steps")
                    && let Some(steps) = v.as_array()
                {
                    let (
                        all_have_status_or_state,
                        any_omitted,
                        non_skipped_indices,
                        non_skipped_count,
                    ) = build_non_skipped_step_index_map(steps, &next_prefix, alias_to_field);
                    let mut matched_trust: Option<(String, String, TrustTier)> = None;
                    let mut matched_safe = false;
                    for (idx, step_val) in steps.iter().enumerate() {
                        let Some(step_obj) = step_val.as_object() else {
                            continue;
                        };
                        let step_matches_err = step_obj.values().any(|sv| match sv {
                            Value::Array(arr) => arr.iter().any(|item| {
                                item.as_object().is_some_and(|eo| {
                                    let item_code =
                                        eo.get("code").and_then(Value::as_str).or_else(|| {
                                            eo.get("extensions")
                                                .and_then(|ex| ex.get("code"))
                                                .and_then(Value::as_str)
                                        });
                                    err_msg.is_some()
                                        && eo.get("message").and_then(Value::as_str) == err_msg
                                        && (err_code.is_none() || item_code == err_code)
                                })
                            }),
                            Value::Object(eo) => {
                                let item_code =
                                    eo.get("code").and_then(Value::as_str).or_else(|| {
                                        eo.get("extensions")
                                            .and_then(|ex| ex.get("code"))
                                            .and_then(Value::as_str)
                                    });
                                err_msg.is_some()
                                    && eo.get("message").and_then(Value::as_str) == err_msg
                                    && (err_code.is_none() || item_code == err_code)
                            }
                            _ => false,
                        });
                        if !step_matches_err {
                            continue;
                        }
                        let step_id =
                            find_all_aliased_fields(step_obj, &next_prefix, alias_to_field, "id")
                                .into_iter()
                                .find_map(|(_, sv)| sv.as_str());
                        let prov_opt = step_id
                            .and_then(|id| step_prov.by_id.get(id).cloned())
                            .or_else(|| {
                                if step_id.is_none() {
                                    if step_prov.by_id.len() == 1 {
                                        step_prov.by_id.values().next().cloned()
                                    } else if !any_omitted && step_prov.ordered.len() == steps.len()
                                    {
                                        step_prov.ordered.get(idx).cloned()
                                    } else if all_have_status_or_state
                                        && non_skipped_count == step_prov.ordered.len()
                                    {
                                        non_skipped_indices.get(idx).copied().flatten().and_then(
                                            |ord_idx| step_prov.ordered.get(ord_idx).cloned(),
                                        )
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            });
                        if let Some((b, op, t)) = prov_opt {
                            if should_spotlight(config, t) {
                                if matched_trust
                                    .as_ref()
                                    .is_none_or(|(_, _, prev)| trust_rank(t) > trust_rank(*prev))
                                {
                                    matched_trust = Some((b, op, t));
                                }
                            } else {
                                matched_safe = true;
                            }
                        }
                    }
                    if let Some(hit) = matched_trust {
                        return Some(Some(hit));
                    }
                    if matched_safe {
                        return Some(None);
                    }
                } else if let Value::Object(child) = v {
                    stack.push((child, next_prefix));
                }
            }
        }
    }

    if err_code.is_some_and(|c| !is_error_possibly_from_branch(Some(c)))
        && let Some(msg) = err_msg
    {
        let mut matched: Option<(String, String, TrustTier)> = None;
        let mut multi = false;
        for (step_id, info) in &step_prov.by_id {
            let needle = format!("step `{step_id}`");
            if msg.contains(&needle) {
                if matched.is_some() {
                    multi = true;
                    break;
                }
                matched = Some(info.clone());
            }
        }
        if !multi && let Some((b, op, t)) = matched {
            return if should_spotlight(config, t) {
                Some(Some((b, op, t)))
            } else {
                Some(None)
            };
        }
    }
    None
}

fn resolve_error_spotlight_source(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    root_type_name: Option<&str>,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    err_val: &Value,
) -> Option<(String, String, TrustTier)> {
    if !config.spotlight {
        return None;
    }
    let err_code = err_val.pointer("/extensions/code").and_then(Value::as_str);
    let Some(rt) = root_type_name else {
        return if is_branch_originated_error_code(err_code) {
            snapshot_untrusted_source(config, snapshot)
        } else {
            None
        };
    };

    if let Some(path_arr) = err_val.get("path").and_then(Value::as_array)
        && !path_arr.is_empty()
    {
        match resolve_error_path_trust(
            config,
            snapshot,
            rt,
            alias_to_field,
            step_prov,
            data_val,
            path_arr,
        ) {
            PathTrustOutcome::Untrusted(b, op, t) => return Some((b, op, t)),
            PathTrustOutcome::Safe => return None,
            PathTrustOutcome::Unresolved => {}
        }
    }

    if is_error_possibly_from_branch(err_code) {
        if let Some(specific) = find_matching_step_error_provenance(
            config,
            alias_to_field,
            data_val,
            step_prov,
            err_val,
        ) {
            return specific;
        }
        if let Some(step_hit) = highest_untrusted_step_provenance(config, &step_prov.by_id) {
            return Some(step_hit);
        }
    }

    let (touches_gap, touches_gap_exec, resolved_any, best_untrusted) =
        scan_selected_field_branches(config, snapshot, rt, alias_to_field);
    if is_error_possibly_from_branch(err_code)
        && let Some(hit) = best_untrusted
    {
        return Some(hit);
    }
    if touches_gap_exec {
        return if is_error_possibly_from_branch(err_code) {
            snapshot_untrusted_source(config, snapshot)
        } else {
            None
        };
    }
    if touches_gap {
        return if is_branch_originated_error_code(err_code) {
            snapshot_untrusted_source(config, snapshot)
        } else {
            None
        };
    }
    if resolved_any {
        return None;
    }

    if is_branch_originated_error_code(err_code)
        || (snapshot.ownership.is_empty()
            && snapshot.joins.active_edge_count() == 0
            && is_error_possibly_from_branch(err_code))
    {
        return snapshot_untrusted_source(config, snapshot);
    }
    None
}

/// Computes spotlighted provenance entries and, when at least one root field in `data` or branch
/// error in `errors` is spotlighted, builds the `<gap:untrusted source="branch/op">…</gap:untrusted>`
/// text rendering while leaving `structured_content` pure JSON (`CMP-007`, `SEC-083`).
pub(crate) fn apply_spotlighting(
    config: &FacadeConfig,
    snapshot: &Snapshot,
    root_type_name: Option<&str>,
    alias_to_field: &AliasMap,
    structured_content: &mut Map<String, Value>,
) -> Option<String> {
    if !config.spotlight {
        return None;
    }

    let step_prov = extract_step_provenance(structured_content);
    let top_errors = structured_content
        .get("errors")
        .and_then(Value::as_array)
        .cloned();
    let mut provenance_entries: Vec<SpotlightProvenance> = Vec::new();
    let mut wrapped_paths: HashMap<String, (String, String, TrustTier)> = HashMap::new();
    let mut error_wrapped_paths: HashMap<String, (String, String, TrustTier)> = HashMap::new();

    let data_snapshot = structured_content.get("data").cloned();
    if let Some(rt) = root_type_name
        && let Some(Value::Object(data_map)) = structured_content.get("data")
    {
        let sctx = McpSpotlightCtx {
            config,
            snapshot,
            alias_to_field,
        };
        if matches!(rt, "GapQuery" | "GapMutation") {
            collect_gap_builtin_step_provenance(
                config,
                snapshot,
                alias_to_field,
                "",
                &Value::Object(data_map.clone()),
                &step_prov,
                data_snapshot.as_ref(),
                top_errors.as_deref(),
                &mut provenance_entries,
                &mut wrapped_paths,
            );
        } else {
            for (response_key, val) in data_map {
                let matching_fields = matching_schema_fields_for_type(
                    snapshot,
                    rt,
                    alias_to_field,
                    response_key,
                    response_key,
                );
                if matching_fields.iter().any(|f| f == "gap") {
                    collect_gap_builtin_step_provenance(
                        config,
                        snapshot,
                        alias_to_field,
                        response_key,
                        val,
                        &step_prov,
                        data_snapshot.as_ref(),
                        top_errors.as_deref(),
                        &mut provenance_entries,
                        &mut wrapped_paths,
                    );
                    continue;
                }
                let mut best_trust: Option<(String, String, TrustTier)> = None;
                let mut child_types: Vec<String> = Vec::new();
                for schema_field in &matching_fields {
                    if schema_field == "__typename" {
                        continue;
                    }
                    if let Some(cand) = resolve_field_branch_trust(snapshot, rt, schema_field)
                        && best_trust
                            .as_ref()
                            .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                    {
                        best_trust = Some(cand);
                    }
                    for child_ty in schema_field_child_types(snapshot, rt, schema_field) {
                        if !child_types.contains(&child_ty) {
                            child_types.push(child_ty);
                        }
                    }
                }
                if let Some((branch_id, op_name, trust)) = best_trust
                    && should_spotlight(config, trust)
                {
                    provenance_entries.push(SpotlightProvenance {
                        field: response_key.clone(),
                        branch: branch_id.clone(),
                        trust,
                    });
                    wrapped_paths.insert(response_key.clone(), (branch_id, op_name, trust));
                    continue;
                }
                for child_ty in child_types {
                    collect_nested_provenance(
                        &sctx,
                        &child_ty,
                        response_key,
                        response_key,
                        val,
                        &mut provenance_entries,
                        &mut wrapped_paths,
                    );
                }
            }
        }
    }

    if let Some(Value::Array(errs)) = structured_content.get("errors") {
        for (idx, err_val) in errs.iter().enumerate() {
            if let Some((branch_id, op_name, trust)) = resolve_error_spotlight_source(
                config,
                snapshot,
                root_type_name,
                alias_to_field,
                &step_prov,
                data_snapshot.as_ref(),
                err_val,
            ) {
                let target_path = if err_val.get("message").is_some() {
                    format!("errors[{idx}].message")
                } else {
                    format!("errors[{idx}]")
                };
                provenance_entries.push(SpotlightProvenance {
                    field: target_path.clone(),
                    branch: branch_id.clone(),
                    trust,
                });
                error_wrapped_paths.insert(target_path, (branch_id, op_name, trust));
            }
        }
    }

    if provenance_entries.is_empty() || (wrapped_paths.is_empty() && error_wrapped_paths.is_empty())
    {
        return None;
    }

    // Deduplicate provenance entries deterministically when array rows repeat the same field path.
    let mut seen_paths = std::collections::BTreeSet::new();
    provenance_entries.retain(|entry| seen_paths.insert(entry.field.clone()));

    let provenance_json: Vec<Value> = provenance_entries
        .iter()
        .map(SpotlightProvenance::to_json)
        .collect();

    // Attach `extensions.gap.provenance` onto `structured_content` BEFORE rendering text,
    // preserving existing step-level provenance entries emitted by pipeline/task executors.
    let ext_entry = structured_content
        .entry("extensions".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !ext_entry.is_object() {
        *ext_entry = Value::Object(Map::new());
    }
    if let Value::Object(ext_map) = ext_entry {
        let gap_entry = ext_map
            .entry("gap".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !gap_entry.is_object() {
            *gap_entry = Value::Object(Map::new());
        }
        if let Value::Object(gap_map) = gap_entry {
            let prov_val = gap_map.get("provenance");
            let mut merged = prov_val
                .and_then(Value::as_array)
                .or_else(|| {
                    prov_val
                        .and_then(|p| p.get("steps"))
                        .and_then(Value::as_array)
                })
                .cloned()
                .unwrap_or_default();
            for entry in provenance_json {
                if !merged.contains(&entry) {
                    merged.push(entry);
                }
            }
            gap_map.insert("provenance".to_owned(), Value::Array(merged));
        }
    }

    let data_rendered = if let Some(Value::Object(data_map)) = structured_content.get("data") {
        let mut data_for_text = Value::Object(data_map.clone());
        super::result::strip_vc_artifact_data_in_value(&mut data_for_text, "", alias_to_field);
        Some(render_spotlight_value(&data_for_text, "", &wrapped_paths))
    } else {
        None
    };

    let errors_rendered = if !error_wrapped_paths.is_empty()
        && let Some(errors_val) = structured_content.get("errors")
    {
        Some(render_spotlight_value(
            errors_val,
            "errors",
            &error_wrapped_paths,
        ))
    } else {
        None
    };

    let mut top_parts: Vec<String> = Vec::with_capacity(structured_content.len());
    for (top_k, top_v) in &*structured_content {
        let top_key_json = escape_spotlight_tags(
            &serde_json::to_string(top_k).unwrap_or_else(|_| "\"\"".to_owned()),
        );
        if top_k == "data"
            && let Some(ref dr) = data_rendered
        {
            top_parts.push(format!("{top_key_json}:{dr}"));
        } else if top_k == "errors"
            && let Some(ref er) = errors_rendered
        {
            top_parts.push(format!("{top_key_json}:{er}"));
        } else if top_k == "extensions" {
            let mut ext_for_text = top_v.clone();
            if let Some(gap_map) = ext_for_text.get_mut("gap").and_then(Value::as_object_mut) {
                gap_map.remove("receipt");
            }
            let encoded = escape_spotlight_tags(
                &serde_json::to_string(&ext_for_text).unwrap_or_else(|_| "null".to_owned()),
            );
            top_parts.push(format!("{top_key_json}:{encoded}"));
        } else {
            let encoded = escape_spotlight_tags(
                &serde_json::to_string(top_v).unwrap_or_else(|_| "null".to_owned()),
            );
            top_parts.push(format!("{top_key_json}:{encoded}"));
        }
    }

    Some(format!("{{{}}}", top_parts.join(",")))
}
