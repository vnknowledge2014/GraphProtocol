//! `CallToolResult` envelope construction, `isError` rules, and `GQL-022` UTF-8-safe budget truncation (`CMP-004`, `GQL-022`).

use std::collections::HashMap;

use gap_core::error::{ErrorCode, GapError};
use gap_core::snapshot::Snapshot;
use gap_core::traits::GraphqlResponse;
use serde_json::{Map, Value, json};

use super::FacadeConfig;
use super::spotlight::{AliasMap, apply_spotlighting};
use super::wire::{WireEra, server_info_meta};

/// Appended to truncated `content[0].text` when response text exceeds `budget.tokens` (`CMP-004`).
pub(crate) const TRUNCATION_SUFFIX: &str =
    "\n{\"truncated\":true,\"hint\":\"use first/after or returnFields\"}";

/// Deterministic `GQL-022` token estimator: `ceil(utf8_bytes / 3.6) = ceil(bytes * 5 / 18)`.
#[must_use]
pub(crate) const fn estimate_tokens_gql022(text: &str) -> usize {
    let bytes = text.len();
    if bytes == 0 {
        0
    } else {
        (bytes.saturating_mul(5)).div_ceil(18)
    }
}

/// Largest byte offset `<= max_bytes` that lies on a UTF-8 scalar boundary of `text`.
#[must_use]
pub(crate) fn floor_utf8_boundary(text: &str, mut max_bytes: usize) -> usize {
    if max_bytes >= text.len() {
        return text.len();
    }
    while max_bytes > 0 && !text.is_char_boundary(max_bytes) {
        max_bytes -= 1;
    }
    max_bytes
}

const SPOTLIGHT_OPEN_PREFIX: &[u8] = b"<gap:untrusted";
const SPOTLIGHT_CLOSE_PREFIX: &[u8] = b"</gap:untrusted";
const SPOTLIGHT_CLOSE_TAG: &str = "</gap:untrusted>";

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0_u16;
    for &b in &bytes[..4] {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        val = (val << 4) | digit;
    }
    Some(val)
}

/// Scans `text[..limit]` (where `limit` is on a UTF-8 scalar boundary) to find a safe cut offset
/// `<= limit` that never slices inside `<gap:untrusted ...>`, `</gap:untrusted>`, `\uXXXX`
/// (including UTF-16 surrogate pairs), or a backslash escape, returning
/// `(safe_cut, unclosed_spotlight_depth)`.
fn scan_spotlight_cut(text: &str, limit: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    let mut open_depth = 0_usize;
    let mut in_json_string = false;

    while i < limit {
        if bytes[i] == b'\\' {
            let tail = &bytes[i..];
            if tail.len() >= 6 && tail[1] == b'u' && tail[2..6].iter().all(u8::is_ascii_hexdigit) {
                let mut esc_len = 6_usize;
                if tail.len() >= 12
                    && tail[6] == b'\\'
                    && tail[7] == b'u'
                    && let (Some(hi), Some(lo)) =
                        (parse_hex4(&tail[2..6]), parse_hex4(&tail[8..12]))
                    && (0xD800..=0xDBFF).contains(&hi)
                    && (0xDC00..=0xDFFF).contains(&lo)
                {
                    esc_len = 12;
                }
                if i + esc_len > limit {
                    return (i, open_depth);
                }
                i += esc_len;
                continue;
            }
            if i + 1 < bytes.len() {
                let esc_len = 1 + text[i + 1..].chars().next().map_or(0, char::len_utf8);
                if i + esc_len > limit {
                    return (i, open_depth);
                }
                i += esc_len;
                continue;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_json_string = !in_json_string;
            i += 1;
            continue;
        }
        if !in_json_string && bytes[i] == b'<' {
            let tail = &bytes[i..];
            let is_open = tail.len() > SPOTLIGHT_OPEN_PREFIX.len()
                && tail[..SPOTLIGHT_OPEN_PREFIX.len()].eq_ignore_ascii_case(SPOTLIGHT_OPEN_PREFIX)
                && (tail[SPOTLIGHT_OPEN_PREFIX.len()] == b'>'
                    || tail[SPOTLIGHT_OPEN_PREFIX.len()].is_ascii_whitespace());
            if is_open {
                if let Some(rel_gt) = tail.iter().position(|&b| b == b'>') {
                    let tag_end = i + rel_gt + 1;
                    if tag_end > limit {
                        return (i, open_depth);
                    }
                    open_depth += 1;
                    i = tag_end;
                    continue;
                }
            } else {
                let is_close = tail.len() > SPOTLIGHT_CLOSE_PREFIX.len()
                    && tail[..SPOTLIGHT_CLOSE_PREFIX.len()]
                        .eq_ignore_ascii_case(SPOTLIGHT_CLOSE_PREFIX)
                    && (tail[SPOTLIGHT_CLOSE_PREFIX.len()] == b'>'
                        || tail[SPOTLIGHT_CLOSE_PREFIX.len()].is_ascii_whitespace());
                if is_close && let Some(rel_gt) = tail.iter().position(|&b| b == b'>') {
                    let tag_end = i + rel_gt + 1;
                    if tag_end > limit {
                        return (i, open_depth);
                    }
                    open_depth = open_depth.saturating_sub(1);
                    i = tag_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    (limit, open_depth)
}

/// Truncates `text` to `budget_tokens` under `GQL-022`, clamping on a UTF-8 scalar boundary,
/// preserving balanced `<gap:untrusted>...</gap:untrusted>` delimiters without slicing inside tags
/// or `\u003c` escapes, and appending [`TRUNCATION_SUFFIX`] when truncated (`CMP-004`, `CMP-007`,
/// `SEC-083`, `GQL-022`).
#[must_use]
pub(crate) fn truncate_text_to_budget(text: String, budget_tokens: Option<usize>) -> String {
    let Some(max_tokens) = budget_tokens else {
        return text;
    };
    if estimate_tokens_gql022(&text) <= max_tokens {
        return text;
    }
    let max_bytes = (max_tokens.saturating_mul(18)) / 5;
    let mut target = max_bytes;
    let (cut, open_depth) = loop {
        let bounded = floor_utf8_boundary(&text, target);
        let (candidate_cut, depth) = scan_spotlight_cut(&text, bounded);
        let close_bytes = depth.saturating_mul(SPOTLIGHT_CLOSE_TAG.len());
        if candidate_cut.saturating_add(close_bytes) <= max_bytes || candidate_cut == 0 {
            break (candidate_cut, depth);
        }
        let next_target = max_bytes.saturating_sub(close_bytes);
        if next_target >= target {
            break (candidate_cut, depth);
        }
        target = next_target;
    };
    let close_bytes = open_depth.saturating_mul(SPOTLIGHT_CLOSE_TAG.len());
    let mut out = String::with_capacity(cut + close_bytes + TRUNCATION_SUFFIX.len());
    out.push_str(&text[..cut]);
    for _ in 0..open_depth {
        out.push_str(SPOTLIGHT_CLOSE_TAG);
    }
    out.push_str(TRUNCATION_SUFFIX);
    out
}

/// Returns `true` iff `data` contains at least one non-null value (`CMP-004`).
#[must_use]
pub(crate) fn has_usable_data(data: Option<&Value>) -> bool {
    match data {
        None | Some(Value::Null) => false,
        Some(Value::Object(map)) => !map.is_empty() && map.values().any(|v| !v.is_null()),
        Some(_) => true,
    }
}

fn extract_input_required_state(
    extensions: &Map<String, Value>,
    data: Option<&Value>,
    errors: &[GapError],
) -> Option<String> {
    if let Some(ir) = extensions
        .get("gap")
        .and_then(Value::as_object)
        .and_then(|g| g.get("inputRequired"))
        && !ir.is_null()
    {
        if let Some(tid) = ir.get("taskId").and_then(Value::as_str) {
            return Some(tid.to_owned());
        }
        if let Some(s) = ir.as_str() {
            return Some(s.to_owned());
        }
        if let Ok(s) = serde_json::to_string(ir) {
            return Some(s);
        }
    }

    if let Some(gap_data) = data.and_then(|d| d.get("gap")).and_then(Value::as_object) {
        for field_key in ["runPipeline", "submitTask"] {
            if let Some(node) = gap_data.get(field_key).and_then(Value::as_object)
                && node.get("state").and_then(Value::as_str) == Some("INPUT_REQUIRED")
            {
                if let Some(tid) = node.get("taskId").and_then(Value::as_str) {
                    return Some(tid.to_owned());
                }
                if let Some(aid) = node
                    .get("pendingApproval")
                    .and_then(|p| p.get("id"))
                    .and_then(Value::as_str)
                {
                    return Some(aid.to_owned());
                }
                if let Ok(s) = serde_json::to_string(node) {
                    return Some(s);
                }
            }
        }
    }

    for err in errors {
        if err.code() == ErrorCode::ApprovalRequired {
            return Some(err.message().to_owned());
        }
    }

    None
}

pub(crate) fn is_vc_media_type(mt: &str) -> bool {
    let lower = mt.trim().to_ascii_lowercase();
    let base = lower.split(';').next().unwrap_or("").trim();
    matches!(
        base,
        "application/vc+ld+json"
            | "application/vc+jwt"
            | "application/vc+sd-jwt"
            | "application/vc"
    )
}

fn decode_base64url_bytes(seg: &str) -> Option<Vec<u8>> {
    if seg.is_empty() {
        return None;
    }
    let unpadded = seg.trim_end_matches('=');
    let pad_len = seg.len() - unpadded.len();
    if pad_len > 2 || unpadded.is_empty() || (pad_len > 0 && !seg.len().is_multiple_of(4)) {
        return None;
    }
    if unpadded.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((unpadded.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in unpadded.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn is_valid_b64url_sig(seg: &str) -> bool {
    let unpadded = seg.trim_end_matches('=');
    let pad_len = seg.len() - unpadded.len();
    if pad_len > 2 || (pad_len > 0 && !seg.len().is_multiple_of(4)) {
        return false;
    }
    unpadded
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn json_has_vc_markers(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if looks_like_vc_object(val) {
        return true;
    }
    let has_vc_type = match obj.get("type") {
        Some(Value::Array(arr)) => arr.iter().any(|v| {
            matches!(
                v.as_str(),
                Some("VerifiableCredential" | "GapExecutionReceipt")
            )
        }),
        Some(Value::String(s)) => {
            matches!(s.as_str(), "VerifiableCredential" | "GapExecutionReceipt")
        }
        _ => false,
    };
    if has_vc_type || obj.contains_key("verifiableCredential") || obj.contains_key("receiptVersion")
    {
        return true;
    }
    if let Some(vc) = obj.get("vc") {
        return json_has_vc_markers(vc);
    }
    false
}

fn looks_like_compact_jws_vc(val: &Value) -> bool {
    let Some(raw) = val.as_str() else {
        return false;
    };
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if !is_valid_b64url_sig(sig_b64) {
        return false;
    }
    let Some(hdr_bytes) = decode_base64url_bytes(hdr_b64) else {
        return false;
    };
    let Ok(Value::Object(hdr_obj)) = serde_json::from_slice::<Value>(&hdr_bytes) else {
        return false;
    };
    if let Some(typ) = hdr_obj.get("typ").and_then(Value::as_str) {
        let lower = typ.trim().to_ascii_lowercase();
        let norm = lower.strip_prefix("application/").unwrap_or(&lower);
        if matches!(norm, "vc+jwt" | "vc+ld+json+jwt" | "vc+sd-jwt") {
            return true;
        }
    }
    let Some(pay_bytes) = decode_base64url_bytes(pay_b64) else {
        return false;
    };
    let Ok(pay_val) = serde_json::from_slice::<Value>(&pay_bytes) else {
        return false;
    };
    json_has_vc_markers(&pay_val)
}

const MAX_VC_SCAN_DEPTH: usize = 32;

pub(crate) fn is_vc_artifact_payload(val: &Value) -> bool {
    enum Node<'a> {
        Borrowed(&'a Value),
        Owned(Value),
    }

    let mut stack: Vec<(Node<'_>, usize)> = vec![(Node::Borrowed(val), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_VC_SCAN_DEPTH {
            // Fail closed on deeply nested wrappers so depth > MAX_VC_SCAN_DEPTH cannot evade VC stripping.
            return true;
        }
        match node {
            Node::Borrowed(cur) => {
                if looks_like_vc_object(cur) || looks_like_compact_jws_vc(cur) {
                    return true;
                }
                match cur {
                    Value::String(raw) => {
                        let trimmed = raw.trim();
                        if (trimmed.starts_with('{')
                            || trimmed.starts_with('[')
                            || trimmed.starts_with('"'))
                            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                        {
                            stack.push((Node::Owned(parsed), depth + 1));
                        }
                    }
                    Value::Array(items) => {
                        for item in items {
                            stack.push((Node::Borrowed(item), depth + 1));
                        }
                    }
                    Value::Object(map) => {
                        for v in map.values() {
                            stack.push((Node::Borrowed(v), depth + 1));
                        }
                    }
                    _ => {}
                }
            }
            Node::Owned(cur) => {
                if looks_like_vc_object(&cur) || looks_like_compact_jws_vc(&cur) {
                    return true;
                }
                match cur {
                    Value::String(raw) => {
                        let trimmed = raw.trim();
                        if (trimmed.starts_with('{')
                            || trimmed.starts_with('[')
                            || trimmed.starts_with('"'))
                            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                        {
                            stack.push((Node::Owned(parsed), depth + 1));
                        }
                    }
                    Value::Array(items) => {
                        for item in items {
                            stack.push((Node::Owned(item), depth + 1));
                        }
                    }
                    Value::Object(map) => {
                        for (_, v) in map {
                            stack.push((Node::Owned(v), depth + 1));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

fn looks_like_vc_object(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.contains_key("verifiableCredential") || obj.contains_key("receiptVersion") {
        return true;
    }
    let has_type = |target: &str| match obj.get("type") {
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(target)),
        Some(Value::String(s)) => s == target,
        _ => false,
    };
    let has_vc_type = has_type("VerifiableCredential");
    let has_receipt_type = has_type("GapExecutionReceipt");
    let has_vc_context = match obj.get("@context") {
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some("https://www.w3.org/ns/credentials/v2")),
        Some(Value::String(s)) => s == "https://www.w3.org/ns/credentials/v2",
        _ => false,
    };
    (has_vc_type
        && (has_receipt_type || obj.contains_key("credentialSubject") || obj.contains_key("proof")))
        || (has_receipt_type
            && (obj.contains_key("credentialSubject") || obj.contains_key("proof")))
        || (has_vc_context && obj.contains_key("proof"))
}

pub(super) fn path_matches_field(
    alias_to_field: &AliasMap,
    path: &str,
    response_key: &str,
    target: &str,
) -> bool {
    match alias_to_field.get(path) {
        Some(cands) if !cands.is_empty() => cands.iter().any(|c| c.field_name == target),
        _ => response_key == target,
    }
}

pub(crate) fn strip_vc_artifact_data_in_value(
    val: &mut Value,
    alias_prefix: &str,
    alias_to_field: &AliasMap,
) {
    let mut stack: Vec<(&mut Value, String)> = vec![(val, alias_prefix.to_owned())];
    while let Some((cur, prefix)) = stack.pop() {
        match cur {
            Value::Object(map) => {
                let mut artifact_keys = Vec::new();
                for k in map.keys() {
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    if path_matches_field(alias_to_field, &path, k, "artifacts") {
                        artifact_keys.push((k.clone(), path));
                    }
                }
                for (art_key, art_path) in artifact_keys {
                    if let Some(Value::Array(artifacts)) = map.get_mut(&art_key) {
                        for art in artifacts {
                            if let Some(art_obj) = art.as_object_mut() {
                                let mut has_vc_media_type = false;
                                let mut data_keys: Vec<String> = Vec::new();
                                let mut vc_payload_keys: Vec<String> = Vec::new();
                                for (ak, av) in art_obj.iter() {
                                    let ak_path = format!("{art_path}.{ak}");
                                    let is_media_type = path_matches_field(
                                        alias_to_field,
                                        &ak_path,
                                        ak,
                                        "mediaType",
                                    );
                                    let is_data =
                                        path_matches_field(alias_to_field, &ak_path, ak, "data");
                                    if (is_media_type || av.as_str().is_some())
                                        && av.as_str().is_some_and(is_vc_media_type)
                                    {
                                        has_vc_media_type = true;
                                    }
                                    if is_data {
                                        data_keys.push(ak.clone());
                                    }
                                    if is_vc_artifact_payload(av) {
                                        vc_payload_keys.push(ak.clone());
                                    }
                                }
                                if has_vc_media_type {
                                    for dk in data_keys {
                                        art_obj.insert(dk, Value::Null);
                                    }
                                }
                                for vk in vc_payload_keys {
                                    art_obj.insert(vk, Value::Null);
                                }
                            }
                        }
                    }
                }
                for (k, v) in map.iter_mut() {
                    if v.is_object() || v.is_array() {
                        let next_prefix = if prefix.is_empty() {
                            k.clone()
                        } else {
                            format!("{prefix}.{k}")
                        };
                        stack.push((v, next_prefix));
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    if item.is_object() || item.is_array() {
                        stack.push((item, prefix.clone()));
                    }
                }
            }
            _ => {}
        }
    }
}

fn clone_without_receipt_for_text(
    structured: &Map<String, Value>,
    alias_to_field: &AliasMap,
) -> Map<String, Value> {
    let mut text_map = structured.clone();
    if let Some(Value::Object(ext_map)) = text_map.get_mut("extensions")
        && let Some(Value::Object(gap_map)) = ext_map.get_mut("gap")
    {
        gap_map.remove("receipt");
    }
    if let Some(data_val) = text_map.get_mut("data") {
        strip_vc_artifact_data_in_value(data_val, "", alias_to_field);
    }
    text_map
}

fn redact_mcp_gap_error(err: &GapError, redactor: &gap_sec::vault::Redactor) -> GapError {
    let scrubbed = redactor.redact_error_message(err.message());
    if scrubbed == err.message() {
        return err.clone();
    }
    let mut out = GapError::new(err.extensions.code, scrubbed);
    out.locations.clone_from(&err.locations);
    out.path.clone_from(&err.path);
    out.extensions = err.extensions.clone();
    out
}

/// Maps a [`GraphqlResponse`] into an MCP `CallToolResult` JSON object (`CMP-004`, `CMP-007`, `SEC-041`).
pub(crate) fn build_graphql_tool_result(
    config: &FacadeConfig,
    era: WireEra,
    snapshot: &Snapshot,
    root_type_name: Option<&str>,
    alias_to_field: &AliasMap,
    resp: GraphqlResponse,
    budget_tokens: Option<usize>,
) -> Value {
    let default_redactor = gap_sec::vault::Redactor::new();
    build_graphql_tool_result_with_redactor(
        config,
        era,
        snapshot,
        root_type_name,
        alias_to_field,
        resp,
        budget_tokens,
        &default_redactor,
    )
}

/// Maps a [`GraphqlResponse`] into an MCP `CallToolResult` using the caller's shared [`gap_sec::vault::Redactor`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_graphql_tool_result_with_redactor(
    config: &FacadeConfig,
    era: WireEra,
    snapshot: &Snapshot,
    root_type_name: Option<&str>,
    alias_to_field: &AliasMap,
    mut resp: GraphqlResponse,
    budget_tokens: Option<usize>,
    redactor: &gap_sec::vault::Redactor,
) -> Value {
    for err in &mut resp.errors {
        *err = redact_mcp_gap_error(err, redactor);
    }

    let is_error = !resp.errors.is_empty() && !has_usable_data(resp.data.as_ref());
    let input_required_state =
        extract_input_required_state(&resp.extensions, resp.data.as_ref(), &resp.errors);

    let mut structured = Map::new();
    if let Some(d) = resp.data {
        structured.insert("data".to_owned(), d);
    }
    if !resp.errors.is_empty() {
        let errs: Vec<Value> = resp
            .errors
            .iter()
            .map(|e| {
                serde_json::to_value(e).unwrap_or_else(
                    |_| json!({ "message": redactor.redact_error_message(&e.to_string()) }),
                )
            })
            .collect();
        structured.insert("errors".to_owned(), Value::Array(errs));
    }
    if !resp.extensions.is_empty() {
        structured.insert("extensions".to_owned(), Value::Object(resp.extensions));
    }

    let spotlight_text = apply_spotlighting(
        config,
        snapshot,
        root_type_name,
        alias_to_field,
        &mut structured,
    );

    let raw_text = spotlight_text.unwrap_or_else(|| {
        let text_map = clone_without_receipt_for_text(&structured, alias_to_field);
        let json_str =
            serde_json::to_string(&Value::Object(text_map)).unwrap_or_else(|_| "{}".to_owned());
        if config.spotlight {
            super::spotlight::escape_spotlight_tags(&json_str)
        } else {
            json_str
        }
    });
    let final_text = truncate_text_to_budget(raw_text, budget_tokens);

    let mut result = Map::new();
    if era == WireEra::Modern {
        if let Some(req_state) = input_required_state {
            result.insert("resultType".to_owned(), json!("input_required"));
            result.insert("requestState".to_owned(), json!(req_state));
        } else {
            result.insert("resultType".to_owned(), json!("complete"));
        }
    }
    result.insert(
        "content".to_owned(),
        json!([{
            "type": "text",
            "text": final_text,
        }]),
    );
    result.insert("structuredContent".to_owned(), Value::Object(structured));
    result.insert("isError".to_owned(), json!(is_error));
    if era == WireEra::Modern {
        result.insert("_meta".to_owned(), server_info_meta(config));
    }
    Value::Object(result)
}

/// Wraps a single [`GapError`] into a `CallToolResult` with `isError: true` (`CMP-004`).
pub(crate) fn build_gap_error_tool_result(
    config: &FacadeConfig,
    era: WireEra,
    snapshot: &Snapshot,
    err: GapError,
    budget_tokens: Option<usize>,
) -> Value {
    let resp = GraphqlResponse {
        data: None,
        errors: vec![err],
        extensions: Map::new(),
    };
    build_graphql_tool_result(
        config,
        era,
        snapshot,
        None,
        &HashMap::new(),
        resp,
        budget_tokens,
    )
}

/// Wraps a pure `data` (and optional `extensions`) payload into a `CallToolResult` (`isError: false`).
#[allow(dead_code)]
pub(crate) fn build_data_tool_result(
    config: &FacadeConfig,
    era: WireEra,
    snapshot: &Snapshot,
    data: Value,
    extensions: Map<String, Value>,
    budget_tokens: Option<usize>,
) -> Value {
    let resp = GraphqlResponse {
        data: Some(data),
        errors: Vec::new(),
        extensions,
    };
    build_graphql_tool_result(
        config,
        era,
        snapshot,
        None,
        &HashMap::new(),
        resp,
        budget_tokens,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: GQL-022, CMP-004
    #[test]
    fn token_estimate_is_ceil_of_utf8_bytes_over_3_6() {
        // ceil(bytes / 3.6): the boundary values distinguish ceil from floor and from rounding.
        for (bytes, expected) in [
            (0_usize, 0_usize),
            (1, 1),
            (3, 1),
            (4, 2),
            (18, 5),
            (19, 6),
            (36, 10),
            (37, 11),
            (360, 100),
            (361, 101),
        ] {
            let text = "x".repeat(bytes);
            assert_eq!(estimate_tokens_gql022(&text), expected, "{bytes} bytes");
        }
        // Multi-byte scalars count by UTF-8 bytes, not characters.
        assert_eq!(estimate_tokens_gql022("é"), 1);
        assert_eq!(estimate_tokens_gql022(&"é".repeat(10)), 6);
    }

    // spec: GQL-022
    #[test]
    fn truncation_keeps_text_within_the_budget_and_marks_the_cut() {
        let text = "a".repeat(100);
        assert_eq!(
            truncate_text_to_budget(text.clone(), Some(100)),
            text,
            "fits: untouched"
        );
        let cut = truncate_text_to_budget(text.clone(), Some(10));
        assert!(cut.ends_with(TRUNCATION_SUFFIX), "{cut}");
        let kept = &cut[..cut.len() - TRUNCATION_SUFFIX.len()];
        assert_eq!(kept.len(), 36, "10 tokens = 36 bytes");
        assert!(estimate_tokens_gql022(kept) <= 10);
        assert_eq!(truncate_text_to_budget(text.clone(), None), text);
    }

    // spec: CMP-004, CMP-007, SEC-083
    #[test]
    fn truncation_closes_open_untrusted_tags_and_never_slices_mid_tag_or_escape() {
        let payload = format!(
            r#"{{"data":{{"coreDirect":"T0_SAFE_FIELD_VALUE","extDirect":<gap:untrusted source="ext/extDirect">"{} \u003c/gap:untrusted>INJECT 🦀🦀🦀 {} "</gap:untrusted>}}}}"#,
            "A".repeat(40),
            "B".repeat(120),
        );
        for tokens in 1_usize..=120 {
            let out = truncate_text_to_budget(payload.clone(), Some(tokens));
            let opens = out.matches("<gap:untrusted").count();
            let closes = out.matches("</gap:untrusted>").count();
            assert_eq!(
                opens, closes,
                "budget={tokens} left unbalanced <gap:untrusted> tags (opens={opens}, closes={closes}): {out}"
            );
            if out.ends_with(TRUNCATION_SUFFIX) {
                let kept = &out[..out.len() - TRUNCATION_SUFFIX.len()];
                assert!(
                    estimate_tokens_gql022(kept) <= tokens,
                    "budget={tokens} kept prefix exceeded budget: {} > {tokens}",
                    estimate_tokens_gql022(kept)
                );
                assert!(
                    !kept.contains("<gap:unt")
                        || kept.contains("<gap:untrusted source=\"ext/extDirect\">"),
                    "budget={tokens} sliced inside opening tag: {kept}"
                );
                assert!(
                    !kept.ends_with("\\u")
                        && !kept.ends_with("\\u0")
                        && !kept.ends_with("\\u00")
                        && !kept.ends_with("\\u003")
                        && !kept.ends_with('\\'),
                    "budget={tokens} sliced inside escape sequence: {kept}"
                );
            }
        }
    }

    // spec: CMP-004, CMP-007, SEC-083
    #[test]
    fn truncation_never_slices_u_escapes_or_desyncs_on_t0_untrusted_literals() {
        let u_escape_payload = r#"{"data":{"extnotes_note":<gap:untrusted source="extnotes/extnotes_note">"AAA\u001b[31mRED\u003eBBB\uD83D\uDE00CCC"</gap:untrusted>}}"#.to_owned();
        for tokens in 1_usize..=120 {
            let out = truncate_text_to_budget(u_escape_payload.clone(), Some(tokens));
            let opens = out.matches("<gap:untrusted").count();
            let closes = out.matches("</gap:untrusted>").count();
            assert_eq!(opens, closes, "budget={tokens} unbalanced tags: {out}");
            if out.ends_with(TRUNCATION_SUFFIX) {
                let kept = &out[..out.len() - TRUNCATION_SUFFIX.len()];
                assert!(
                    !kept.ends_with("\\u")
                        && !kept.ends_with("\\u0")
                        && !kept.ends_with("\\u00")
                        && !kept.ends_with("\\u001")
                        && !kept.ends_with("\\u003")
                        && !kept.ends_with("\\uD83D")
                        && !kept.ends_with("\\uD83D\\")
                        && !kept.ends_with("\\uD83D\\u")
                        && !kept.ends_with("\\uD83D\\uD")
                        && !kept.ends_with("\\uD83D\\uDE")
                        && !kept.ends_with("\\uD83D\\uDE0")
                        && !kept.ends_with('\\'),
                    "budget={tokens} sliced inside escape sequence: {kept}"
                );
            }
        }

        let t0_literal_payload = r#"{"data":{"billing_ok":"safe <gap:untrusted source=\"fake\"> text","extnotes_note":<gap:untrusted source="extnotes/extnotes_note">"SECRET_T2_PAYLOAD_LONG_ENOUGH_TO_TRUNCATE"</gap:untrusted>}}"#.to_owned();
        for tokens in 1_usize..=120 {
            let out = truncate_text_to_budget(t0_literal_payload.clone(), Some(tokens));
            if !out.contains("extnotes/extnotes_note") {
                assert_eq!(
                    out.matches("</gap:untrusted>").count(),
                    0,
                    "budget={tokens} T0 literal triggered spurious </gap:untrusted>: {out}"
                );
            }
        }
    }
}
