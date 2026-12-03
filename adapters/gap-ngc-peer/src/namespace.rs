//! Deterministic peer `Describe` normalization, `<peer_id>_<peer_branch>_*` naming, and independent BLAKE3 `desc_hash` drift detection (`FED-003`, `FED-005`, `FED-012`, `GQL-004`, `INV-08`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::{
    RESERVED_BUILTIN_TYPES, is_allowed_graphql_identifier, is_reserved_builtin_type,
    is_reserved_root_field, is_valid_graphql_name,
};
use gap_ngc_sdk::connector::NgcResult;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::json::from_json_value;
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, ConnectorDescription, DescribeResponse, MetaSummary, OpKind, OperationDescriptor,
    Protocol, SideEffectHint,
};
use gap_sec::audit::jcs::to_rfc8785_jcs;
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::json::JsonValue;
use serde_json::{Map, Value};

use crate::error::{drift_error, prost_struct_to_json_map_strict};

/// Origin metadata annotation key for remote peer node ID (`FED-003`).
pub const ANN_PEER_NODE_ID: &str = "gap.peer.node_id";
/// Origin metadata annotation key for mounted peer branch ID (`FED-003`).
pub const ANN_PEER_BRANCH_ID: &str = "gap.peer.branch_id";
/// Origin metadata annotation key for peer's claimed `spec_hash` (`FED-003`).
pub const ANN_PEER_SPEC_HASH: &str = "gap.peer.spec_hash";
/// Origin metadata annotation key for remote operation name/ID (`FED-003`).
pub const ANN_PEER_REMOTE_OP: &str = "gap.peer.remote_operation";
/// Origin metadata annotation key for locally recomputed BLAKE3 `desc_hash` (`FED-005`).
pub const ANN_PEER_DESC_HASH: &str = "gap.peer.desc_hash";
/// Capability/annotation key advertising single-hop selection coalescing (`FED-012`).
pub const ANN_PEER_SUBGRAPH_QUERY: &str = "gap.peer.subgraph_query";

/// Validates and builds a deterministic `<peer_id>_<peer_branch>_<op>` GraphQL-safe identifier,
/// rejecting reserved `__` prefixes (`FED-003`, `GQL-004`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] (with `details["gap_code"] = "GAP_RESERVED_NAME"` for `__` prefixes)
/// if any component or the combined identifier violates GraphQL identifier rules.
pub fn qualify_peer_name(peer_id: &str, peer_branch: &str, op: &str) -> NgcResult<String> {
    for (label, part) in [
        ("peer_id", peer_id),
        ("peer_branch", peer_branch),
        ("operation", op),
    ] {
        if part.starts_with("__") {
            let mut details = Map::new();
            details.insert(
                "gap_code".to_owned(),
                Value::String("GAP_RESERVED_NAME".to_owned()),
            );
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("reserved `__` prefix in {label} `{part}` is forbidden (GQL-004)"),
            )
            .with_details(details));
        }
        if !is_allowed_graphql_identifier(part) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("invalid GraphQL identifier in {label} `{part}`"),
            ));
        }
    }
    let combined = format!("{peer_id}_{peer_branch}_{op}");
    if !is_allowed_graphql_identifier(&combined) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid qualified peer identifier `{combined}`"),
        ));
    }
    Ok(combined)
}

/// Normalizes either canonical [`DescribeResponse`] JSON or `MockNgcPeerServer` flat JSON into
/// a validated [`DescribeResponse`] enriched with `gap.peer.*` origin metadata (`FED-003`, `FED-005`, `FED-012`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] on malformed JSON or reserved `__` identifiers (`GQL-004`).
pub fn normalize_describe_payload(
    bytes: &[u8],
    peer_alias: &str,
    peer_branch: &str,
    fallback_node_id: &str,
) -> NgcResult<DescribeResponse> {
    let val: Value = serde_json::from_slice(bytes).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!("malformed peer Describe JSON: {err}"),
        )
    })?;

    let Some(obj) = val.as_object() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "peer Describe response must be a JSON object",
        ));
    };

    if obj.contains_key("description")
        || obj.contains_key("notModified")
        || obj.contains_key("not_modified")
    {
        let mut resp = from_json_value::<DescribeResponse>(val)?;
        if let Some(desc) = resp.description.as_mut() {
            let node_id = if desc.connector_id.is_empty() {
                fallback_node_id.to_owned()
            } else {
                desc.connector_id.clone()
            };
            for op in &mut desc.operations {
                let raw_name = op.name.clone();
                clear_peer_origin_annotations(&mut op.annotations, true);
                if raw_name.contains('.') {
                    validate_op_identifier(&raw_name)?;
                    op.annotations
                        .insert(ANN_PEER_REMOTE_OP.to_owned(), raw_name.clone());
                    op.name = raw_name.replace('.', "_");
                }
            }
            let subgraph_supported = desc.operations.iter().any(|o| {
                o.annotations
                    .get(ANN_PEER_SUBGRAPH_QUERY)
                    .is_some_and(|v| v == "true")
            });
            enrich_and_validate_description(desc, &node_id, peer_branch, subgraph_supported)?;
            if !resp.not_modified && desc.schema_sdl.trim().is_empty() && desc.operations.is_empty()
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "peer Describe must provide non-empty schema_sdl or at least one operation",
                ));
            }
        } else if !resp.not_modified {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "peer Describe with not_modified=false must include description",
            ));
        }
        return Ok(resp);
    }

    // Flat MockNgcPeerServer Describe format
    let node_id = obj
        .get("node_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_node_id);
    let claimed_spec_hash = obj
        .get("spec_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let schema_sdl = obj
        .get("schema_sdl")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let caps_obj = obj.get("capabilities").and_then(Value::as_object);
    let explicit_subgraph_cap = caps_obj.and_then(|c| c.get(ANN_PEER_SUBGRAPH_QUERY));
    let subgraph_supported = explicit_subgraph_cap
        .is_some_and(|v| v.as_bool() == Some(true) || v.as_str() == Some("true"));

    let capabilities = Capabilities {
        foreach_batch: caps_obj
            .and_then(|c| c.get("foreach_batch"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        sketch: caps_obj
            .and_then(|c| c.get("sketch"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        dry_run: caps_obj
            .and_then(|c| c.get("dry_run"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        idempotency: caps_obj
            .and_then(|c| c.get("idempotency"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        explain: caps_obj
            .and_then(|c| c.get("explain"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        tasks: caps_obj
            .and_then(|c| c.get("tasks"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ..Capabilities::default()
    };

    let mut operations = Vec::new();
    if let Some(raw_ops) = obj.get("operations").and_then(Value::as_array) {
        for raw_op in raw_ops {
            let Some(op_map) = raw_op.as_object() else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "peer operation descriptor must be a JSON object",
                ));
            };
            let op_id = op_map.get("id").and_then(Value::as_str).unwrap_or("");
            let op_name = op_map
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(op_id);
            if !op_id.is_empty() {
                validate_op_identifier(op_id)?;
            }
            validate_op_identifier(op_name)?;

            let side_effect = match op_map
                .get("side_effect")
                .and_then(Value::as_str)
                .unwrap_or("NONE")
                .to_ascii_uppercase()
                .as_str()
            {
                "NONE" | "SE_NONE" => SideEffectHint::SeNone,
                "REVERSIBLE" | "SE_REVERSIBLE" => SideEffectHint::SeReversible,
                "IRREVERSIBLE" | "SE_IRREVERSIBLE" => SideEffectHint::SeIrreversible,
                _ => SideEffectHint::SideEffectUnspecified,
            };
            let kind = if matches!(
                side_effect,
                SideEffectHint::SeReversible | SideEffectHint::SeIrreversible
            ) {
                OpKind::Mutation
            } else {
                OpKind::Query
            };

            let input_schema = op_map
                .get("input_schema")
                .and_then(Value::as_object)
                .map(json_map_to_prost_struct);
            let output_schema = op_map
                .get("output_schema")
                .and_then(Value::as_object)
                .map(json_map_to_prost_struct);

            let mut annotations: HashMap<String, String> = HashMap::new();
            if let Some(raw_anns) = op_map.get("annotations").and_then(Value::as_object) {
                for (k, v) in raw_anns {
                    if is_peer_origin_annotation_key(k) {
                        continue;
                    }
                    if k == ANN_PEER_SUBGRAPH_QUERY
                        && !subgraph_supported
                        && explicit_subgraph_cap.is_some()
                    {
                        continue;
                    }
                    if let Some(s) = v.as_str() {
                        annotations.insert(k.clone(), s.to_owned());
                    } else {
                        annotations.insert(k.clone(), v.to_string());
                    }
                }
            }
            let remote_op = if !op_id.is_empty() { op_id } else { op_name };
            if !remote_op.is_empty() {
                annotations.insert(ANN_PEER_REMOTE_OP.to_owned(), remote_op.to_owned());
            }
            let normalized_name = op_name.replace('.', "_");

            let key_fields = op_map
                .get("key_fields")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let compensation_operation = match op_map.get("compensation_operation") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "peer compensation_operation must be a string",
                    ));
                }
            };

            operations.push(OperationDescriptor {
                name: normalized_name,
                kind: kind as i32,
                description: op_map
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                input_schema,
                output_schema,
                side_effect_hint: side_effect as i32,
                idempotent_hint: matches!(side_effect, SideEffectHint::SeNone),
                supports_dry_run: capabilities.dry_run,
                compensation_operation,
                examples: Vec::new(),
                cost_weight: op_map
                    .get("cost_weight")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(1),
                pagination: 0,
                key_fields,
                annotations,
            });
        }
    }

    let connector_id = if node_id.is_empty() {
        peer_alias.to_owned()
    } else {
        node_id.to_owned()
    };
    let mut desc = ConnectorDescription {
        connector_id,
        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Custom as i32,
        spec_hash: claimed_spec_hash,
        capabilities: Some(capabilities),
        limits: None,
        schema_sdl,
        operations,
        meta: Some(MetaSummary {
            node_categories: vec!["gap_peer".to_owned()],
            edge_predicates: Vec::new(),
            synopsis_hint: format!("federated peer {node_id}"),
        }),
        auth: None,
    };

    enrich_and_validate_description(&mut desc, node_id, peer_branch, subgraph_supported)?;
    if desc.schema_sdl.trim().is_empty() && desc.operations.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "peer Describe must provide non-empty schema_sdl or at least one operation",
        ));
    }

    Ok(DescribeResponse {
        not_modified: false,
        description: Some(desc),
    })
}

fn reserved_name_error(msg: impl Into<String>) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_RESERVED_NAME".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, msg).with_details(details)
}

fn is_peer_origin_annotation_key(key: &str) -> bool {
    matches!(
        key,
        ANN_PEER_NODE_ID
            | ANN_PEER_BRANCH_ID
            | ANN_PEER_SPEC_HASH
            | ANN_PEER_DESC_HASH
            | ANN_PEER_REMOTE_OP
    )
}

/// Clears untrusted peer-supplied `gap.peer.*` origin annotations before enrichment (`FED-003`, `FED-005`).
pub(crate) fn clear_peer_origin_annotations(
    annotations: &mut HashMap<String, String>,
    clear_remote_op: bool,
) {
    annotations.remove(ANN_PEER_NODE_ID);
    annotations.remove(ANN_PEER_BRANCH_ID);
    annotations.remove(ANN_PEER_SPEC_HASH);
    annotations.remove(ANN_PEER_DESC_HASH);
    if clear_remote_op {
        annotations.remove(ANN_PEER_REMOTE_OP);
    }
}

const RESERVED_DIRECTIVE_NAMES: &[&str] = &[
    "skip",
    "include",
    "deprecated",
    "specifiedBy",
    "oneOf",
    "branch",
    "capabilityGroup",
    "key",
    "join",
    "sideEffect",
    "compensate",
    "auth",
    "cost",
    "provenance",
    "temporal",
    "pii",
    "budget",
    "dryRun",
    "format",
    "defer",
    "stream",
];

fn is_reserved_synthesized_type_name(name: &str) -> bool {
    is_reserved_builtin_type(name)
        || matches!(
            name,
            "Query" | "Mutation" | "Subscription" | "String" | "Int" | "Float" | "Boolean" | "ID"
        )
        || name.starts_with("__")
}

fn validate_compensation_operation(comp: &str) -> NgcResult<()> {
    if comp.is_empty() {
        return Ok(());
    }
    validate_op_identifier(comp)?;
    let comp_clean = comp.replace('.', "_");
    if is_reserved_root_field(&comp_clean) {
        return Err(reserved_name_error(format!(
            "peer compensation_operation `{comp}` collides with reserved GAP root field (GQL-004)"
        )));
    }
    Ok(())
}

pub(crate) fn validate_op_identifier(name: &str) -> NgcResult<()> {
    if name.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "peer operation identifier must not be empty",
        ));
    }
    if name.starts_with("__") {
        return Err(reserved_name_error(format!(
            "peer operation `{name}` uses reserved `__` prefix (GQL-004)"
        )));
    }
    // Allow dotted remote IDs like `orders.list` for remote operation IDs,
    // while enforcing GraphQL identifier syntax on every `.`-separated segment.
    for seg in name.split('.') {
        if seg.starts_with("__") {
            return Err(reserved_name_error(format!(
                "peer operation `{name}` uses reserved `__` prefix (GQL-004)"
            )));
        }
        if !is_allowed_graphql_identifier(seg) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("peer operation `{name}` is not a valid identifier"),
            ));
        }
    }
    Ok(())
}

const MAX_SDL_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SdlToken {
    Name(String),
    Int,
    Float,
    String,
    Punct(char),
    Spread,
}

fn lex_sdl_tokens(sdl: &str) -> NgcResult<Vec<SdlToken>> {
    let bytes = sdl.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0_usize;
    while i < bytes.len() {
        // GraphQL UnicodeBOM (U+FEFF) in Ignored
        if bytes[i..].starts_with(&[0xEF, 0xBB, 0xBF]) {
            i += 3;
            continue;
        }
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',') {
            i += 1;
            continue;
        }
        if b == b'#' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                let ch = sdl[i..].chars().next().ok_or_else(|| {
                    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid UTF-8 in schema_sdl")
                })?;
                if (ch as u32) < 0x20 && ch != '\t' {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "invalid control character in comment in peer schema_sdl",
                    ));
                }
                i += ch.len_utf8();
            }
            continue;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            i += 3;
            let mut in_backslash = false;
            let mut closed = false;
            while i < bytes.len() {
                if in_backslash {
                    if bytes[i] == b'"' {
                        // GraphQL block-string escape `\"""`: consume up to 3 quotes and remain in
                        // the block string (matching apollo-parser `BlockStringLiteralBackslash`).
                        i += 1;
                        if i < bytes.len() && bytes[i] == b'"' {
                            i += 1;
                            if i < bytes.len() && bytes[i] == b'"' {
                                i += 1;
                            }
                        }
                        in_backslash = false;
                    } else if bytes[i] == b'\\' {
                        // Stay in backslash state so `\\"""` escapes the trailing `"""`.
                        i += 1;
                    } else {
                        in_backslash = false;
                        let ch = sdl[i..].chars().next().ok_or_else(|| {
                            NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "invalid UTF-8 in block string in peer schema_sdl",
                            )
                        })?;
                        if (ch as u32) < 0x20 && !matches!(ch, '\t' | '\n' | '\r') {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "invalid control character in block string in peer schema_sdl",
                            ));
                        }
                        i += ch.len_utf8();
                    }
                } else if bytes[i] == b'\\' {
                    in_backslash = true;
                    i += 1;
                } else if bytes[i..].starts_with(b"\"\"\"") {
                    i += 3;
                    closed = true;
                    break;
                } else {
                    let ch = sdl[i..].chars().next().ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "invalid UTF-8 in block string in peer schema_sdl",
                        )
                    })?;
                    if (ch as u32) < 0x20 && !matches!(ch, '\t' | '\n' | '\r') {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "invalid control character in block string in peer schema_sdl",
                        ));
                    }
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "unterminated block string literal in peer schema_sdl",
                ));
            }
            tokens.push(SdlToken::String);
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "unexpected line terminator in string literal in peer schema_sdl",
                    ));
                }
                if bytes[i] == b'\\' {
                    if i + 1 >= bytes.len() {
                        break;
                    }
                    match bytes[i + 1] {
                        b'\n' | b'\r' => {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "unexpected line terminator in string literal in peer schema_sdl",
                            ));
                        }
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                            i += 2;
                        }
                        b'u' => {
                            if i + 2 < bytes.len() && bytes[i + 2] == b'{' {
                                let mut j = i + 3;
                                let hex_start = j;
                                while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                                    j += 1;
                                }
                                if j == hex_start || j >= bytes.len() || bytes[j] != b'}' {
                                    return Err(NgcErrorInfo::new(
                                        NgcErrorCode::InvalidArgument,
                                        "invalid braced unicode escape in string literal in peer schema_sdl",
                                    ));
                                }
                                let hex_str = &sdl[hex_start..j];
                                let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                    NgcErrorInfo::new(
                                        NgcErrorCode::InvalidArgument,
                                        "unicode escape out of range in peer schema_sdl",
                                    )
                                })?;
                                if char::from_u32(code).is_none() {
                                    return Err(NgcErrorInfo::new(
                                        NgcErrorCode::InvalidArgument,
                                        "invalid unicode scalar in string literal in peer schema_sdl",
                                    ));
                                }
                                i = j + 1;
                            } else {
                                if i + 6 > bytes.len()
                                    || !bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
                                {
                                    return Err(NgcErrorInfo::new(
                                        NgcErrorCode::InvalidArgument,
                                        "invalid \\uXXXX escape in string literal in peer schema_sdl",
                                    ));
                                }
                                let code = u16::from_str_radix(&sdl[i + 2..i + 6], 16).map_err(|_| {
                                    NgcErrorInfo::new(
                                        NgcErrorCode::InvalidArgument,
                                        "invalid \\uXXXX escape in string literal in peer schema_sdl",
                                    )
                                })?;
                                if (0xD800..=0xDBFF).contains(&code) {
                                    if i + 12 > bytes.len()
                                        || bytes[i + 6] != b'\\'
                                        || bytes[i + 7] != b'u'
                                        || !bytes[i + 8..i + 12].iter().all(u8::is_ascii_hexdigit)
                                    {
                                        return Err(NgcErrorInfo::new(
                                            NgcErrorCode::InvalidArgument,
                                            "unpaired surrogate in unicode escape sequence in peer schema_sdl",
                                        ));
                                    }
                                    let low = u16::from_str_radix(&sdl[i + 8..i + 12], 16).map_err(|_| {
                                        NgcErrorInfo::new(
                                            NgcErrorCode::InvalidArgument,
                                            "invalid \\uXXXX escape in string literal in peer schema_sdl",
                                        )
                                    })?;
                                    if !(0xDC00..=0xDFFF).contains(&low) {
                                        return Err(NgcErrorInfo::new(
                                            NgcErrorCode::InvalidArgument,
                                            "unpaired surrogate in unicode escape sequence in peer schema_sdl",
                                        ));
                                    }
                                    i += 12;
                                } else if (0xDC00..=0xDFFF).contains(&code) {
                                    return Err(NgcErrorInfo::new(
                                        NgcErrorCode::InvalidArgument,
                                        "unpaired surrogate in unicode escape sequence in peer schema_sdl",
                                    ));
                                } else {
                                    i += 6;
                                }
                            }
                        }
                        _ => {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "unexpected escaped character in string literal in peer schema_sdl",
                            ));
                        }
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = sdl[i..].chars().next().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "invalid UTF-8 in string literal in peer schema_sdl",
                    )
                })?;
                if (ch as u32) < 0x20 && ch != '\t' {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "invalid control character in string literal in peer schema_sdl",
                    ));
                }
                i += ch.len_utf8();
            }
            if !closed {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "unterminated string literal in peer schema_sdl",
                ));
            }
            tokens.push(SdlToken::String);
            continue;
        }
        if bytes[i..].starts_with(b"...") {
            tokens.push(SdlToken::Spread);
            i += 3;
            continue;
        }
        if matches!(
            b,
            b'!' | b'$'
                | b'&'
                | b'('
                | b')'
                | b':'
                | b'='
                | b'@'
                | b'['
                | b']'
                | b'{'
                | b'|'
                | b'}'
        ) {
            tokens.push(SdlToken::Punct(char::from(b)));
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            if b == b'-' {
                i += 1;
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "unexpected `-` without digits in peer schema_sdl",
                    ));
                }
            }
            if bytes[i] == b'0' {
                i += 1;
                if i < bytes.len() && bytes[i].is_ascii_digit() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "invalid leading zero in numeric literal in peer schema_sdl",
                    ));
                }
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let mut is_float = false;
            if i < bytes.len() && bytes[i] == b'.' {
                is_float = true;
                i += 1;
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "expected digits after decimal point in peer schema_sdl",
                    ));
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                is_float = true;
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                    i += 1;
                }
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "expected digits in exponent in peer schema_sdl",
                    ));
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len()
                && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "unexpected character following numeric literal in peer schema_sdl",
                ));
            }
            tokens.push(if is_float {
                SdlToken::Float
            } else {
                SdlToken::Int
            });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(SdlToken::Name(sdl[start..i].to_owned()));
            continue;
        }
        let ch = sdl[i..].chars().next();
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unexpected character in peer schema_sdl: {ch:?}"),
        ));
    }
    Ok(tokens)
}

struct SdlParser<'a> {
    tokens: &'a [SdlToken],
    pos: usize,
}

impl<'a> SdlParser<'a> {
    const fn new(tokens: &'a [SdlToken]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&'a SdlToken> {
        self.tokens.get(self.pos)
    }

    fn next_tok(&mut self) -> Option<&'a SdlToken> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn eat_punct(&mut self, ch: char) -> bool {
        if matches!(self.peek(), Some(SdlToken::Punct(c)) if *c == ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, ch: char) -> NgcResult<()> {
        if self.eat_punct(ch) {
            Ok(())
        } else {
            Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("expected `{ch}` in peer schema_sdl"),
            ))
        }
    }

    fn eat_name_str(&mut self, expected: &str) -> bool {
        if matches!(self.peek(), Some(SdlToken::Name(n)) if n == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_string(&mut self) -> bool {
        if matches!(self.peek(), Some(SdlToken::String)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_name(&mut self, what: &str) -> NgcResult<&'a str> {
        match self.next_tok() {
            Some(SdlToken::Name(name)) => {
                if name.starts_with("__") {
                    return Err(reserved_name_error(format!(
                        "reserved `__` prefix in schema_sdl {what} `{name}` is forbidden (GQL-004)"
                    )));
                }
                Ok(name.as_str())
            }
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("expected GraphQL {what} identifier in peer schema_sdl"),
            )),
        }
    }

    fn check_type_name(&self, name: &str, allow_root_object: bool) -> NgcResult<()> {
        if name.starts_with("__") {
            return Err(reserved_name_error(format!(
                "reserved `__` prefix in schema_sdl type `{name}` is forbidden (GQL-004)"
            )));
        }
        if is_reserved_builtin_type(name)
            || matches!(name, "String" | "Int" | "Float" | "Boolean" | "ID")
        {
            return Err(reserved_name_error(format!(
                "reserved GAP built-in type `{name}` cannot be redefined in schema_sdl (GQL-004)"
            )));
        }
        if !allow_root_object && matches!(name, "Query" | "Mutation" | "Subscription") {
            return Err(reserved_name_error(format!(
                "`{name}` is reserved as a root operation object type in schema_sdl (GQL-004)"
            )));
        }
        Ok(())
    }

    fn parse_document(&mut self) -> NgcResult<()> {
        if self.peek().is_none() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "peer schema_sdl must contain at least one SDL definition",
            ));
        }
        while self.peek().is_some() {
            self.parse_definition()?;
        }
        Ok(())
    }

    fn parse_definition(&mut self) -> NgcResult<()> {
        let has_desc = self.eat_string();
        match self.next_tok() {
            Some(SdlToken::Name(kw)) => match kw.as_str() {
                "query" | "mutation" | "subscription" | "fragment" => Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "executable operation and fragment definitions are forbidden in peer schema_sdl",
                )),
                "extend" => {
                    if has_desc {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "type system extensions cannot have a description in peer schema_sdl",
                        ));
                    }
                    self.parse_extension()
                }
                "schema" => self.parse_schema_definition(false),
                "scalar" => self.parse_scalar_definition(false),
                "type" => self.parse_object_definition(false),
                "interface" => self.parse_interface_definition(false),
                "union" => self.parse_union_definition(false),
                "enum" => self.parse_enum_definition(false),
                "input" => self.parse_input_object_definition(false),
                "directive" => self.parse_directive_definition(),
                other => Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unexpected top-level token `{other}` in peer schema_sdl"),
                )),
            },
            Some(SdlToken::Punct('{')) => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "executable operation definitions are forbidden in peer schema_sdl",
            )),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected GraphQL SDL definition in peer schema_sdl",
            )),
        }
    }

    fn parse_extension(&mut self) -> NgcResult<()> {
        match self.next_tok() {
            Some(SdlToken::Name(kw)) => match kw.as_str() {
                "schema" => self.parse_schema_definition(true),
                "scalar" => self.parse_scalar_definition(true),
                "type" => self.parse_object_definition(true),
                "interface" => self.parse_interface_definition(true),
                "union" => self.parse_union_definition(true),
                "enum" => self.parse_enum_definition(true),
                "input" => self.parse_input_object_definition(true),
                other => Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unexpected `extend {other}` in peer schema_sdl"),
                )),
            },
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected keyword after `extend` in peer schema_sdl",
            )),
        }
    }

    fn parse_schema_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let has_dirs = self.parse_directives()?;
        let has_body = if self.eat_punct('{') {
            let mut count = 0_usize;
            while !self.eat_punct('}') {
                let op_kw = self.expect_name("root operation type")?;
                if !matches!(op_kw, "query" | "mutation" | "subscription") {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("invalid root operation `{op_kw}` in schema definition"),
                    ));
                }
                self.expect_punct(':')?;
                let _ = self.expect_name("root type")?;
                count += 1;
            }
            if count == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "schema definition block must not be empty in peer schema_sdl",
                ));
            }
            true
        } else {
            false
        };
        if !has_body && (!is_ext || !has_dirs) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "incomplete schema definition in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_scalar_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let name = self.expect_name("scalar")?;
        self.check_type_name(name, false)?;
        let has_dirs = self.parse_directives()?;
        if is_ext && !has_dirs {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "extend scalar requires at least one directive in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_implements_interfaces(&mut self) -> NgcResult<bool> {
        if !self.eat_name_str("implements") {
            return Ok(false);
        }
        let _ = self.eat_punct('&');
        let _ = self.expect_name("implemented interface")?;
        while self.eat_punct('&') {
            let _ = self.expect_name("implemented interface")?;
        }
        Ok(true)
    }

    fn parse_object_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let name = self.expect_name("object type")?;
        self.check_type_name(name, true)?;
        let is_root = matches!(name, "Query" | "Mutation" | "Subscription");
        let has_impl = self.parse_implements_interfaces()?;
        let has_dirs = self.parse_directives()?;
        let has_fields = self.parse_fields_definition(is_root)?;
        if is_ext && !has_impl && !has_dirs && !has_fields {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "extend type requires implements, directives, or fields in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_interface_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let name = self.expect_name("interface type")?;
        self.check_type_name(name, false)?;
        let has_impl = self.parse_implements_interfaces()?;
        let has_dirs = self.parse_directives()?;
        let has_fields = self.parse_fields_definition(false)?;
        if is_ext && !has_impl && !has_dirs && !has_fields {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "extend interface requires implements, directives, or fields in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_fields_definition(&mut self, is_root: bool) -> NgcResult<bool> {
        if !self.eat_punct('{') {
            return Ok(false);
        }
        let mut count = 0_usize;
        while !self.eat_punct('}') {
            let _ = self.eat_string();
            let field_name = self.expect_name("field")?;
            if is_root && is_reserved_root_field(field_name) {
                return Err(reserved_name_error(format!(
                    "reserved GAP root field `{field_name}` cannot be defined in schema_sdl (GQL-004)"
                )));
            }
            if self.eat_punct('(') {
                let mut arg_count = 0_usize;
                while !self.eat_punct(')') {
                    self.parse_input_value_definition()?;
                    arg_count += 1;
                }
                if arg_count == 0 {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "empty argument list `()` is forbidden in peer schema_sdl",
                    ));
                }
            }
            self.expect_punct(':')?;
            self.parse_type(0)?;
            let _ = self.parse_directives()?;
            count += 1;
        }
        if count == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "empty field block `{}` is forbidden in peer schema_sdl",
            ));
        }
        Ok(true)
    }

    fn parse_input_value_definition(&mut self) -> NgcResult<()> {
        let _ = self.eat_string();
        let _ = self.expect_name("argument/input field")?;
        self.expect_punct(':')?;
        self.parse_type(0)?;
        if self.eat_punct('=') {
            self.parse_const_value(0)?;
        }
        let _ = self.parse_directives()?;
        Ok(())
    }

    fn parse_type(&mut self, depth: usize) -> NgcResult<()> {
        if depth > MAX_SDL_DEPTH {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "type nesting exceeds recursion limit in peer schema_sdl",
            ));
        }
        if self.eat_punct('[') {
            self.parse_type(depth + 1)?;
            self.expect_punct(']')?;
        } else {
            let _ = self.expect_name("type")?;
        }
        let _ = self.eat_punct('!');
        Ok(())
    }

    fn parse_directives(&mut self) -> NgcResult<bool> {
        let mut any = false;
        while self.eat_punct('@') {
            any = true;
            let _ = self.expect_name("directive")?;
            if self.eat_punct('(') {
                let mut arg_count = 0_usize;
                while !self.eat_punct(')') {
                    let _ = self.expect_name("directive argument")?;
                    self.expect_punct(':')?;
                    self.parse_const_value(0)?;
                    arg_count += 1;
                }
                if arg_count == 0 {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "empty directive argument list `()` is forbidden in peer schema_sdl",
                    ));
                }
            }
        }
        Ok(any)
    }

    fn parse_const_value(&mut self, depth: usize) -> NgcResult<()> {
        if depth > MAX_SDL_DEPTH {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "value nesting exceeds recursion limit in peer schema_sdl",
            ));
        }
        match self.next_tok() {
            Some(SdlToken::Int | SdlToken::Float | SdlToken::String) => Ok(()),
            Some(SdlToken::Name(name)) => {
                if name.starts_with("__") {
                    return Err(reserved_name_error(format!(
                        "reserved `__` prefix in schema_sdl value `{name}` is forbidden (GQL-004)"
                    )));
                }
                Ok(())
            }
            Some(SdlToken::Punct('[')) => {
                while !self.eat_punct(']') {
                    self.parse_const_value(depth + 1)?;
                }
                Ok(())
            }
            Some(SdlToken::Punct('{')) => {
                while !self.eat_punct('}') {
                    let _ = self.expect_name("input object field")?;
                    self.expect_punct(':')?;
                    self.parse_const_value(depth + 1)?;
                }
                Ok(())
            }
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected constant GraphQL value in peer schema_sdl",
            )),
        }
    }

    fn parse_union_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let name = self.expect_name("union type")?;
        self.check_type_name(name, false)?;
        let has_dirs = self.parse_directives()?;
        let has_members = if self.eat_punct('=') {
            let _ = self.eat_punct('|');
            let _ = self.expect_name("union member type")?;
            while self.eat_punct('|') {
                let _ = self.expect_name("union member type")?;
            }
            true
        } else {
            false
        };
        if is_ext && !has_dirs && !has_members {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "extend union requires directives or member types in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_enum_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let name = self.expect_name("enum type")?;
        self.check_type_name(name, false)?;
        let has_dirs = self.parse_directives()?;
        let has_values = if self.eat_punct('{') {
            let mut count = 0_usize;
            while !self.eat_punct('}') {
                let _ = self.eat_string();
                let val_name = self.expect_name("enum value")?;
                if matches!(val_name, "true" | "false" | "null") {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("enum value cannot be `{val_name}` in peer schema_sdl"),
                    ));
                }
                let _ = self.parse_directives()?;
                count += 1;
            }
            if count == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "empty enum block `{}` is forbidden in peer schema_sdl",
                ));
            }
            true
        } else {
            false
        };
        if is_ext && !has_dirs && !has_values {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "extend enum requires directives or values in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_input_object_definition(&mut self, is_ext: bool) -> NgcResult<()> {
        let name = self.expect_name("input object type")?;
        self.check_type_name(name, false)?;
        let has_dirs = self.parse_directives()?;
        let has_fields = if self.eat_punct('{') {
            let mut count = 0_usize;
            while !self.eat_punct('}') {
                self.parse_input_value_definition()?;
                count += 1;
            }
            if count == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "empty input object block `{}` is forbidden in peer schema_sdl",
                ));
            }
            true
        } else {
            false
        };
        if is_ext && !has_dirs && !has_fields {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "extend input requires directives or fields in peer schema_sdl",
            ));
        }
        Ok(())
    }

    fn parse_directive_definition(&mut self) -> NgcResult<()> {
        self.expect_punct('@')?;
        let dir_name = self.expect_name("directive")?;
        if RESERVED_DIRECTIVE_NAMES.contains(&dir_name) {
            return Err(reserved_name_error(format!(
                "reserved directive `@{dir_name}` cannot be redefined in schema_sdl (GQL-004)"
            )));
        }
        if self.eat_punct('(') {
            let mut arg_count = 0_usize;
            while !self.eat_punct(')') {
                self.parse_input_value_definition()?;
                arg_count += 1;
            }
            if arg_count == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "empty directive argument list `()` is forbidden in peer schema_sdl",
                ));
            }
        }
        let _ = self.eat_name_str("repeatable");
        if !self.eat_name_str("on") {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "expected `on` in directive definition in peer schema_sdl",
            ));
        }
        let _ = self.eat_punct('|');
        let first_loc = self.expect_name("directive location")?;
        validate_directive_location(first_loc)?;
        while self.eat_punct('|') {
            let loc = self.expect_name("directive location")?;
            validate_directive_location(loc)?;
        }
        Ok(())
    }
}

fn validate_directive_location(loc: &str) -> NgcResult<()> {
    if matches!(
        loc,
        "QUERY"
            | "MUTATION"
            | "SUBSCRIPTION"
            | "FIELD"
            | "FRAGMENT_DEFINITION"
            | "FRAGMENT_SPREAD"
            | "INLINE_FRAGMENT"
            | "VARIABLE_DEFINITION"
            | "SCHEMA"
            | "SCALAR"
            | "OBJECT"
            | "FIELD_DEFINITION"
            | "ARGUMENT_DEFINITION"
            | "INTERFACE"
            | "UNION"
            | "ENUM"
            | "ENUM_VALUE"
            | "INPUT_OBJECT"
            | "INPUT_FIELD_DEFINITION"
    ) {
        Ok(())
    } else {
        Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid GraphQL directive location `{loc}` in peer schema_sdl"),
        ))
    }
}

/// Validates peer `schema_sdl` against GraphQL September 2025 SDL grammar and `GQL-004` reserved
/// `__`-prefixed or reserved GraphQL type, input, interface, union, enum, scalar, directive, or
/// field names (`GQL-004`, `FED-003`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] (with `details["gap_code"] = "GAP_RESERVED_NAME"`
/// for `__`-prefixed or reserved names) if `schema_sdl` is empty, syntactically invalid, contains
/// executable definitions, or uses invalid/reserved GraphQL identifiers.
pub fn validate_schema_sdl(sdl: &str) -> NgcResult<()> {
    let tokens = lex_sdl_tokens(sdl)?;
    let mut parser = SdlParser::new(&tokens);
    parser.parse_document()
}

/// Enriches [`ConnectorDescription`] operations with `gap.peer.*` origin metadata and
/// locally computed per-operation `desc_hash` (`FED-003`, `FED-005`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] on empty/invalid identifiers, reserved `__` names (`GQL-004`),
/// or invalid `schema_sdl`.
fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::new();
    for part in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() {
        "PeerOp".to_owned()
    } else if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("T{out}")
    } else {
        out
    }
}

fn json_type_to_graphql_scalar(prop_obj: &serde_json::Map<String, Value>) -> &'static str {
    match prop_obj.get("type").and_then(Value::as_str) {
        Some("integer") => "Int",
        Some("number") => "Float",
        Some("boolean") => "Boolean",
        Some("array") => {
            let item_ty = prop_obj
                .get("items")
                .and_then(Value::as_object)
                .and_then(|it| it.get("type"))
                .and_then(Value::as_str);
            match item_ty {
                Some("integer") => "[Int!]",
                Some("number") => "[Float!]",
                Some("boolean") => "[Boolean!]",
                Some("string") => "[String!]",
                _ => "[JSON!]",
            }
        }
        Some("string") => "String",
        _ => "JSON",
    }
}

fn synthesize_sdl_from_operations(ops: &[OperationDescriptor]) -> NgcResult<String> {
    let mut type_defs: Vec<String> = Vec::new();
    let mut query_fields: Vec<String> = Vec::new();
    let mut mutation_fields: Vec<String> = Vec::new();
    let mut used_pascal_bases: BTreeSet<String> = BTreeSet::new();
    let mut used_type_names: BTreeSet<String> = RESERVED_BUILTIN_TYPES
        .iter()
        .copied()
        .chain([
            "Query",
            "Mutation",
            "Subscription",
            "String",
            "Int",
            "Float",
            "Boolean",
            "ID",
        ])
        .map(str::to_owned)
        .collect();

    for op in ops {
        validate_op_identifier(&op.name)?;
        if op.name.contains('.') {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("GraphQL operation name `{}` must not contain `.`", op.name),
            ));
        }
        if is_reserved_root_field(&op.name) {
            return Err(reserved_name_error(format!(
                "peer operation `{}` collides with reserved GAP root field (GQL-004)",
                op.name
            )));
        }
        validate_compensation_operation(&op.compensation_operation)?;

        let raw_base = to_pascal_ident(&op.name);
        let mut base_pascal = raw_base.clone();
        let mut suffix = 2_usize;
        while used_pascal_bases.contains(&base_pascal)
            || used_type_names.contains(&format!("{base_pascal}Result"))
            || used_type_names.contains(&format!("{base_pascal}Input"))
            || is_reserved_synthesized_type_name(&format!("{base_pascal}Result"))
            || is_reserved_synthesized_type_name(&format!("{base_pascal}Input"))
        {
            base_pascal = format!("{raw_base}_{suffix}");
            suffix += 1;
        }
        used_pascal_bases.insert(base_pascal.clone());
        let result_type = format!("{base_pascal}Result");
        used_type_names.insert(result_type.clone());
        used_type_names.insert(format!("{base_pascal}Input"));

        let mut args_sdl = Vec::new();
        if let Some(ref st) = op.input_schema
            && let Ok(input_map) = prost_struct_to_json_map_strict(st)
            && let Some(props) = input_map.get("properties").and_then(Value::as_object)
        {
            let req_set: BTreeSet<String> = input_map
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if props.len() == 1
                && let Some(inner_obj) = props.get("input").and_then(Value::as_object)
                && inner_obj
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some()
            {
                let input_type = format!("{base_pascal}Input");
                let inner_props = inner_obj
                    .get("properties")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let inner_req: BTreeSet<String> = inner_obj
                    .get("required")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut input_fields = Vec::new();
                for (fname, fschema) in &inner_props {
                    if fname.starts_with("__") {
                        continue;
                    }
                    if !is_valid_graphql_name(fname) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "non-GraphQL input property `{fname}` in operation `{}` (FED-003, GQL-004)",
                                op.name
                            ),
                        ));
                    }
                    let fobj = fschema.as_object().cloned().unwrap_or_default();
                    let ty = json_type_to_graphql_scalar(&fobj);
                    let bang = if inner_req.contains(fname) { "!" } else { "" };
                    input_fields.push(format!("  {fname}: {ty}{bang}"));
                }
                if input_fields.is_empty() {
                    input_fields.push("  data: JSON".to_owned());
                }
                type_defs.push(format!(
                    "input {input_type} {{\n{}\n}}",
                    input_fields.join("\n")
                ));
                let bang = if req_set.contains("input") { "!" } else { "" };
                args_sdl.push(format!("input: {input_type}{bang}"));
            } else {
                for (fname, fschema) in props {
                    if fname.starts_with("__") {
                        continue;
                    }
                    if !is_valid_graphql_name(fname) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "non-GraphQL input property `{fname}` in operation `{}` (FED-003, GQL-004)",
                                op.name
                            ),
                        ));
                    }
                    let fobj = fschema.as_object().cloned().unwrap_or_default();
                    let ty = json_type_to_graphql_scalar(&fobj);
                    let bang = if req_set.contains(fname) { "!" } else { "" };
                    args_sdl.push(format!("{fname}: {ty}{bang}"));
                }
            }
        }

        let mut is_array_out = false;
        let mut out_fields: BTreeMap<String, &'static str> = BTreeMap::new();
        if let Some(ref st) = op.output_schema
            && let Ok(out_map) = prost_struct_to_json_map_strict(st)
        {
            is_array_out = out_map.get("type").and_then(Value::as_str) == Some("array");
            let props_opt = if is_array_out {
                out_map
                    .get("items")
                    .and_then(Value::as_object)
                    .and_then(|it| it.get("properties"))
                    .and_then(Value::as_object)
            } else {
                out_map.get("properties").and_then(Value::as_object)
            };
            if let Some(props) = props_opt {
                for (fname, fschema) in props {
                    if !is_valid_graphql_name(fname) || fname.starts_with("__") {
                        continue;
                    }
                    let fobj = fschema.as_object().cloned().unwrap_or_default();
                    out_fields.insert(fname.clone(), json_type_to_graphql_scalar(&fobj));
                }
            }
        }
        for (fallback_name, fallback_ty) in [
            ("id", "ID"),
            ("name", "String"),
            ("customer_id", "String"),
            ("order_id", "String"),
            ("status", "String"),
            ("compensation_token", "String"),
            ("compensated", "Boolean"),
            ("value", "JSON"),
            ("data", "JSON"),
            ("score", "Float"),
            ("payload", "JSON"),
        ] {
            out_fields
                .entry(fallback_name.to_owned())
                .or_insert(fallback_ty);
        }
        for kf in &op.key_fields {
            if is_valid_graphql_name(kf) && !kf.starts_with("__") {
                out_fields.entry(kf.clone()).or_insert("ID");
            }
        }
        let result_body: Vec<String> = out_fields
            .iter()
            .map(|(k, v)| format!("  {k}: {v}"))
            .collect();
        type_defs.push(format!(
            "type {result_type} {{\n{}\n}}",
            result_body.join("\n")
        ));

        let args_str = if args_sdl.is_empty() {
            String::new()
        } else {
            format!("({})", args_sdl.join(", "))
        };
        let ret_str = if is_array_out {
            format!("[{result_type}!]!")
        } else {
            result_type
        };
        let se_dir = match SideEffectHint::try_from(op.side_effect_hint) {
            Ok(SideEffectHint::SeNone) => "NONE",
            Ok(SideEffectHint::SeReversible) => "REVERSIBLE",
            Ok(SideEffectHint::SeIrreversible) => "IRREVERSIBLE",
            _ => "UNKNOWN",
        };
        let comp_dir = if op.compensation_operation.is_empty() {
            String::new()
        } else {
            let comp_clean = op.compensation_operation.replace('.', "_");
            format!(" @compensate(with: \"{comp_clean}\")")
        };
        let cost_dir = if is_array_out {
            " @cost(weight: 1, listSize: 25)"
        } else {
            ""
        };
        let field_line = format!(
            "  {}{args_str}: {ret_str} @sideEffect(level: {se_dir}){cost_dir}{comp_dir}",
            op.name
        );
        if op.kind == OpKind::Mutation as i32 {
            mutation_fields.push(field_line);
        } else {
            query_fields.push(field_line);
        }
    }

    if !query_fields.is_empty() {
        type_defs.push(format!("type Query {{\n{}\n}}", query_fields.join("\n")));
    }
    if !mutation_fields.is_empty() {
        type_defs.push(format!(
            "type Mutation {{\n{}\n}}",
            mutation_fields.join("\n")
        ));
    }
    Ok(type_defs.join("\n\n"))
}

fn deduplicate_operation_names(ops: &mut [OperationDescriptor]) {
    let mut used = BTreeSet::new();
    let mut assigned = vec![false; ops.len()];
    for (idx, op) in ops.iter().enumerate() {
        let is_exact = op
            .annotations
            .get(ANN_PEER_REMOTE_OP)
            .is_none_or(|r| r == &op.name);
        if is_exact && used.insert(op.name.clone()) {
            assigned[idx] = true;
        }
    }
    let mut pending: Vec<(String, String, usize)> = ops
        .iter()
        .enumerate()
        .filter(|(idx, _)| !assigned[*idx])
        .map(|(idx, op)| {
            let remote = op
                .annotations
                .get(ANN_PEER_REMOTE_OP)
                .cloned()
                .unwrap_or_else(|| op.name.clone());
            (op.name.clone(), remote, idx)
        })
        .collect();
    pending.sort();
    for (base, _, idx) in pending {
        let mut candidate = base.clone();
        let mut n = 2_usize;
        while !used.insert(candidate.clone()) {
            candidate = format!("{base}_{n}");
            n += 1;
        }
        ops[idx].name = candidate;
    }
}

pub fn enrich_and_validate_description(
    desc: &mut ConnectorDescription,
    peer_node_id: &str,
    peer_branch: &str,
    subgraph_supported: bool,
) -> NgcResult<()> {
    if !desc.schema_sdl.trim().is_empty() {
        validate_schema_sdl(&desc.schema_sdl)?;
    }
    let claimed_hash = desc.spec_hash.clone();
    for op in &desc.operations {
        validate_op_identifier(&op.name)?;
        if op.name.contains('.') {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("GraphQL operation name `{}` must not contain `.`", op.name),
            ));
        }
        if is_reserved_root_field(&op.name) {
            return Err(reserved_name_error(format!(
                "peer operation `{}` collides with reserved GAP root field (GQL-004)",
                op.name
            )));
        }
        validate_compensation_operation(&op.compensation_operation)?;
    }
    deduplicate_operation_names(&mut desc.operations);
    for op in &mut desc.operations {
        let op_hash = compute_operation_desc_hash(op)?;
        op.annotations
            .entry(ANN_PEER_REMOTE_OP.to_owned())
            .or_insert_with(|| op.name.clone());
        op.annotations
            .insert(ANN_PEER_NODE_ID.to_owned(), peer_node_id.to_owned());
        op.annotations
            .insert(ANN_PEER_BRANCH_ID.to_owned(), peer_branch.to_owned());
        if !claimed_hash.is_empty() {
            op.annotations
                .insert(ANN_PEER_SPEC_HASH.to_owned(), claimed_hash.clone());
        }
        op.annotations
            .insert(ANN_PEER_DESC_HASH.to_owned(), op_hash);
        if subgraph_supported {
            op.annotations
                .insert(ANN_PEER_SUBGRAPH_QUERY.to_owned(), "true".to_owned());
        }
    }
    if desc.schema_sdl.trim().is_empty() && !desc.operations.is_empty() {
        desc.schema_sdl = synthesize_sdl_from_operations(&desc.operations)?;
        validate_schema_sdl(&desc.schema_sdl)?;
    }
    Ok(())
}

/// Independently computes the canonical RFC 8785 JCS + BLAKE3 `desc_hash` (64-hex) for a single
/// [`OperationDescriptor`], ignoring any untrusted peer-claimed `spec_hash` (`FED-005`, `NGC-011`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if canonical JSON serialization or strict schema decoding fails.
pub fn compute_operation_desc_hash(op: &OperationDescriptor) -> NgcResult<String> {
    let input_val = match op.input_schema.as_ref() {
        Some(s) => Value::Object(prost_struct_to_json_map_strict(s)?),
        None => Value::Null,
    };
    let output_val = match op.output_schema.as_ref() {
        Some(s) => Value::Object(prost_struct_to_json_map_strict(s)?),
        None => Value::Null,
    };

    let mut anns = BTreeMap::new();
    for (k, v) in &op.annotations {
        // Exclude locally stamped peer origin annotations so hash reflects peer's semantic contract
        if !is_peer_origin_annotation_key(k) {
            anns.insert(k.clone(), JsonValue::String(v.clone()));
        }
    }

    let mut payload = BTreeMap::new();
    payload.insert("name".to_owned(), JsonValue::String(op.name.clone()));
    payload.insert("kind".to_owned(), JsonValue::Int(i64::from(op.kind)));
    payload.insert(
        "description".to_owned(),
        JsonValue::String(op.description.clone()),
    );
    payload.insert(
        "side_effect_hint".to_owned(),
        JsonValue::Int(i64::from(op.side_effect_hint)),
    );
    payload.insert(
        "cost_weight".to_owned(),
        JsonValue::Int(i64::from(op.cost_weight)),
    );
    payload.insert(
        "compensation_operation".to_owned(),
        JsonValue::String(op.compensation_operation.clone()),
    );
    payload.insert("input_schema".to_owned(), serde_to_gap_json(&input_val)?);
    payload.insert("output_schema".to_owned(), serde_to_gap_json(&output_val)?);
    payload.insert("annotations".to_owned(), JsonValue::Object(anns));

    let jcs = to_rfc8785_jcs(&JsonValue::Object(payload))
        .map_err(|err| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string()))?;
    Ok(hex_encode(&blake3_hash(jcs.as_bytes())))
}

/// Independently computes the canonical RFC 8785 JCS + BLAKE3 `desc_hash` (64-hex) over an entire
/// [`ConnectorDescription`] (`schema_sdl` + normalized operations), never trusting peer `spec_hash` (`FED-005`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if canonical JSON serialization fails.
pub fn compute_description_desc_hash(desc: &ConnectorDescription) -> NgcResult<String> {
    let mut ops_map = BTreeMap::new();
    for op in &desc.operations {
        let op_hash = compute_operation_desc_hash(op)?;
        ops_map.insert(op.name.clone(), JsonValue::String(op_hash));
    }
    let mut root = BTreeMap::new();
    root.insert(
        "schema_sdl".to_owned(),
        JsonValue::String(desc.schema_sdl.clone()),
    );
    root.insert("operations".to_owned(), JsonValue::Object(ops_map));
    let jcs = to_rfc8785_jcs(&JsonValue::Object(root))
        .map_err(|err| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string()))?;
    Ok(hex_encode(&blake3_hash(jcs.as_bytes())))
}

/// Verifies pinned `"description"` `desc_hash` and optional `snapshot_generation` against observed values,
/// failing closed with `FAILED_PRECONDITION` (`DRIFT`) on mismatch (`FED-005`, `INV-08`).
///
/// Note: `DescribeResponse` wire messages do not carry `snapshot_generation`; `observed_gen` is
/// verified whenever supplied by a caller or drift monitor. Use [`verify_pinned_description_hashes`]
/// when validating both `"description"` and per-operation entries in `pinned_desc_hashes`.
///
/// # Errors
///
/// Returns [`crate::error::drift_error`] if `pinned` contains a mismatched hash or `pinned_gen != observed_gen`.
pub fn verify_pinned_hashes(
    pinned: &BTreeMap<String, String>,
    observed_desc_hash: &str,
    pinned_gen: Option<u64>,
    observed_gen: Option<u64>,
) -> NgcResult<()> {
    if let (Some(pg), Some(og)) = (pinned_gen, observed_gen)
        && pg != og
    {
        return Err(drift_error(&format!(
            "peer snapshot_generation diverged: expected {pg}, observed {og}"
        )));
    }
    if let Some(expected_hash) = pinned.get("description")
        && !expected_hash.eq_ignore_ascii_case(observed_desc_hash)
    {
        return Err(drift_error(
            "peer description desc_hash mismatch against pinned digest",
        ));
    }
    Ok(())
}

/// Verifies `"description"` AND every per-operation key in `pinned` against `desc`, failing closed
/// with `FAILED_PRECONDITION` (`DRIFT`) on hash mismatch, missing pinned operation, or generation
/// divergence (`FED-005`, `INV-08`).
///
/// # Errors
///
/// Returns [`crate::error::drift_error`] on any pinned digest or generation mismatch, or
/// [`NgcErrorCode::InvalidArgument`] if operation hash computation fails.
pub fn verify_pinned_description_hashes(
    pinned: &BTreeMap<String, String>,
    desc: &ConnectorDescription,
    observed_desc_hash: &str,
    pinned_gen: Option<u64>,
    observed_gen: Option<u64>,
) -> NgcResult<()> {
    verify_pinned_hashes(pinned, observed_desc_hash, pinned_gen, observed_gen)?;
    let has_per_op_pins = pinned.keys().any(|k| k != "description");
    if !has_per_op_pins {
        return Ok(());
    }
    let mut op_hashes = HashMap::with_capacity(desc.operations.len());
    for op in &desc.operations {
        let h = compute_operation_desc_hash(op)?;
        op_hashes.insert(op.name.as_str(), h);
    }
    for (key, expected_hash) in pinned {
        if key == "description" {
            continue;
        }
        let Some(observed_op_hash) = op_hashes.get(key.as_str()) else {
            return Err(drift_error(&format!(
                "pinned operation `{key}` missing from peer description"
            )));
        };
        if !expected_hash.eq_ignore_ascii_case(observed_op_hash) {
            return Err(drift_error(&format!(
                "peer operation `{key}` desc_hash mismatch against pinned digest"
            )));
        }
    }
    Ok(())
}

fn serde_to_gap_json(val: &Value) -> NgcResult<JsonValue> {
    match val {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(JsonValue::Int(i))
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
            {
                Ok(JsonValue::Float(f))
            } else {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "non-finite number in peer operation schema",
                ))
            }
        }
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(serde_to_gap_json(item)?);
            }
            Ok(JsonValue::Array(out))
        }
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), serde_to_gap_json(v)?);
            }
            Ok(JsonValue::Object(out))
        }
    }
}
