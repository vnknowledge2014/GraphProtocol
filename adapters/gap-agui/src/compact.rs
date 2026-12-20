//! AG-UI v1.0 stream compaction (`ag-ui-protocol/ag-ui` Serialization, `CMP-026`).

use serde_json::{Map, Value};

use crate::events::{AgUiEvent, EventType};

const MAX_STATE_DELTA_OPS: usize = 1_024;
const MAX_COMPACTED_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;

fn json_byte_len_within_limit(val: &Value, remaining: &mut usize) -> bool {
    match val {
        Value::Null => {
            *remaining = match remaining.checked_sub(4) {
                Some(r) => r,
                None => return false,
            };
            true
        }
        Value::Bool(b) => {
            let need = if *b { 4 } else { 5 };
            *remaining = match remaining.checked_sub(need) {
                Some(r) => r,
                None => return false,
            };
            true
        }
        Value::Number(n) => {
            let need = n.to_string().len();
            *remaining = match remaining.checked_sub(need) {
                Some(r) => r,
                None => return false,
            };
            true
        }
        Value::String(s) => {
            let need = s.len().saturating_add(2);
            *remaining = match remaining.checked_sub(need) {
                Some(r) => r,
                None => return false,
            };
            true
        }
        Value::Array(items) => {
            *remaining = match remaining.checked_sub(2) {
                Some(r) => r,
                None => return false,
            };
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    *remaining = match remaining.checked_sub(1) {
                        Some(r) => r,
                        None => return false,
                    };
                }
                if !json_byte_len_within_limit(item, remaining) {
                    return false;
                }
            }
            true
        }
        Value::Object(map) => {
            *remaining = match remaining.checked_sub(2) {
                Some(r) => r,
                None => return false,
            };
            for (idx, (k, v)) in map.iter().enumerate() {
                let overhead = k.len().saturating_add(3 + usize::from(idx > 0));
                *remaining = match remaining.checked_sub(overhead) {
                    Some(r) => r,
                    None => return false,
                };
                if !json_byte_len_within_limit(v, remaining) {
                    return false;
                }
            }
            true
        }
    }
}

fn snapshot_within_byte_limit(val: &Value) -> bool {
    let mut remaining = MAX_COMPACTED_SNAPSHOT_BYTES;
    json_byte_len_within_limit(val, &mut remaining)
}

fn merge_metadata(target: &mut Option<Map<String, Value>>, incoming: Option<&Map<String, Value>>) {
    let Some(inc) = incoming else {
        return;
    };
    let dst = target.get_or_insert_with(Map::new);
    for (k, v) in inc {
        dst.insert(k.clone(), v.clone());
    }
}

fn parse_json_pointer(ptr: &str) -> Option<Vec<String>> {
    if ptr.is_empty() {
        return Some(Vec::new());
    }
    let rest = ptr.strip_prefix('/')?;
    let mut tokens = Vec::new();
    for raw in rest.split('/') {
        let mut decoded = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('0') => decoded.push('~'),
                    Some('1') => decoded.push('/'),
                    _ => return None,
                }
            } else {
                decoded.push(ch);
            }
        }
        tokens.push(decoded);
    }
    Some(tokens)
}

fn parse_rfc6901_array_index(token: &str) -> Option<usize> {
    if token == "0" {
        return Some(0);
    }
    let bytes = token.as_bytes();
    if bytes.is_empty() || !matches!(bytes[0], b'1'..=b'9') || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    token.parse::<usize>().ok()
}

fn get_at_pointer<'a>(root: &'a Value, tokens: &[String]) -> Option<&'a Value> {
    let mut cur = root;
    for tok in tokens {
        match cur {
            Value::Object(map) => {
                cur = map.get(tok)?;
            }
            Value::Array(arr) => {
                let idx = parse_rfc6901_array_index(tok)?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn resolve_parent_mut<'a>(root: &'a mut Value, parent_tokens: &[String]) -> Option<&'a mut Value> {
    let mut cur = root;
    for tok in parent_tokens {
        match cur {
            Value::Object(map) => {
                cur = map.get_mut(tok)?;
            }
            Value::Array(arr) => {
                let idx = parse_rfc6901_array_index(tok)?;
                cur = arr.get_mut(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn apply_add(root: &mut Value, tokens: &[String], val: Value) -> Option<()> {
    let Some((last, parent_tokens)) = tokens.split_last() else {
        *root = val;
        return Some(());
    };
    let parent = resolve_parent_mut(root, parent_tokens)?;
    match parent {
        Value::Object(map) => {
            map.insert(last.clone(), val);
            Some(())
        }
        Value::Array(arr) => {
            if last == "-" {
                arr.push(val);
                return Some(());
            }
            let idx = parse_rfc6901_array_index(last)?;
            if idx > arr.len() {
                return None;
            }
            arr.insert(idx, val);
            Some(())
        }
        _ => None,
    }
}

fn apply_remove(root: &mut Value, tokens: &[String]) -> Option<Value> {
    let (last, parent_tokens) = tokens.split_last()?;
    let parent = resolve_parent_mut(root, parent_tokens)?;
    match parent {
        Value::Object(map) => map.remove(last),
        Value::Array(arr) => {
            let idx = parse_rfc6901_array_index(last)?;
            if idx >= arr.len() {
                return None;
            }
            Some(arr.remove(idx))
        }
        _ => None,
    }
}

fn apply_replace(root: &mut Value, tokens: &[String], val: Value) -> Option<()> {
    let Some((last, parent_tokens)) = tokens.split_last() else {
        *root = val;
        return Some(());
    };
    let parent = resolve_parent_mut(root, parent_tokens)?;
    match parent {
        Value::Object(map) => {
            let slot = map.get_mut(last)?;
            *slot = val;
            Some(())
        }
        Value::Array(arr) => {
            let idx = parse_rfc6901_array_index(last)?;
            let slot = arr.get_mut(idx)?;
            *slot = val;
            Some(())
        }
        _ => None,
    }
}

fn is_proper_prefix(prefix: &[String], path: &[String]) -> bool {
    prefix.len() < path.len() && path[..prefix.len()] == *prefix
}

fn apply_single_patch_op(root: &mut Value, op: &Value) -> Option<()> {
    let obj = op.as_object()?;
    let action = obj.get("op").and_then(Value::as_str)?;
    let path_str = obj.get("path").and_then(Value::as_str)?;
    let path = parse_json_pointer(path_str)?;

    match action {
        "add" => {
            let val = obj.get("value")?.clone();
            apply_add(root, &path, val)
        }
        "remove" => {
            let _ = apply_remove(root, &path)?;
            Some(())
        }
        "replace" => {
            let val = obj.get("value")?.clone();
            apply_replace(root, &path, val)
        }
        "move" => {
            let from_str = obj.get("from").and_then(Value::as_str)?;
            let from = parse_json_pointer(from_str)?;
            if is_proper_prefix(&from, &path) {
                return None;
            }
            if from == path {
                let _ = get_at_pointer(root, &from)?;
                return Some(());
            }
            let val = apply_remove(root, &from)?;
            apply_add(root, &path, val)
        }
        "copy" => {
            let from_str = obj.get("from").and_then(Value::as_str)?;
            let from = parse_json_pointer(from_str)?;
            let val = get_at_pointer(root, &from)?.clone();
            apply_add(root, &path, val)
        }
        "test" => {
            let expected = obj.get("value")?;
            let actual = get_at_pointer(root, &path)?;
            (actual == expected).then_some(())
        }
        _ => None,
    }
}

fn apply_state_delta_ops(snapshot: &mut Value, ops: &[Value]) -> bool {
    if ops.len() > MAX_STATE_DELTA_OPS || !snapshot_within_byte_limit(snapshot) {
        return false;
    }
    let mut staged = snapshot.clone();
    for op in ops {
        if apply_single_patch_op(&mut staged, op).is_none() {
            return false;
        }
        if !snapshot_within_byte_limit(&staged) {
            return false;
        }
    }
    *snapshot = staged;
    true
}

/// Compacts verbose AG-UI event streams while preserving semantics (`CMP-026`):
///
/// - Merges adjacent `TEXT_MESSAGE_CONTENT` chunks carrying the same `message_id`.
/// - Merges adjacent `TOOL_CALL_ARGS` chunks carrying the same `tool_call_id`.
/// - Collapses intermediate `STATE_DELTA` ops directly into the latest `STATE_SNAPSHOT`
///   and merges per-key metadata (`last write wins`).
#[must_use]
pub fn compact_events(events: &[AgUiEvent]) -> Vec<AgUiEvent> {
    let mut out: Vec<AgUiEvent> = Vec::with_capacity(events.len());
    let mut last_snapshot_idx: Option<usize> = None;

    for ev in events {
        match ev.event_type {
            EventType::TextMessageContent => {
                last_snapshot_idx = None;
                if let Some(prev) = out.last_mut()
                    && prev.event_type == EventType::TextMessageContent
                    && prev.message_id == ev.message_id
                    && prev.subagent_run_id == ev.subagent_run_id
                {
                    let buf = prev.delta.get_or_insert_with(String::new);
                    if let Some(chunk) = &ev.delta {
                        buf.push_str(chunk);
                    }
                    merge_metadata(&mut prev.metadata, ev.metadata.as_ref());
                    prev.timestamp = ev.timestamp.or(prev.timestamp);
                    continue;
                }
                out.push(ev.clone());
            }
            EventType::ToolCallArgs => {
                last_snapshot_idx = None;
                if let Some(prev) = out.last_mut()
                    && prev.event_type == EventType::ToolCallArgs
                    && prev.tool_call_id == ev.tool_call_id
                    && prev.subagent_run_id == ev.subagent_run_id
                {
                    let buf = prev.delta.get_or_insert_with(String::new);
                    if let Some(chunk) = &ev.delta {
                        buf.push_str(chunk);
                    }
                    merge_metadata(&mut prev.metadata, ev.metadata.as_ref());
                    prev.timestamp = ev.timestamp.or(prev.timestamp);
                    continue;
                }
                out.push(ev.clone());
            }
            EventType::StateSnapshot => {
                if let Some(prev_idx) = last_snapshot_idx
                    && let Some(prev) = out.get_mut(prev_idx)
                    && prev.subagent_run_id == ev.subagent_run_id
                {
                    prev.snapshot = ev.snapshot.clone();
                    merge_metadata(&mut prev.metadata, ev.metadata.as_ref());
                    prev.timestamp = ev.timestamp.or(prev.timestamp);
                    continue;
                }
                last_snapshot_idx = Some(out.len());
                out.push(ev.clone());
            }
            EventType::StateDelta => {
                if let Some(prev_idx) = last_snapshot_idx
                    && let Some(prev) = out.get_mut(prev_idx)
                    && prev.subagent_run_id == ev.subagent_run_id
                    && let Some(snap) = prev.snapshot.as_mut()
                    && let Some(ops) = ev.delta_ops.as_deref()
                    && apply_state_delta_ops(snap, ops)
                {
                    merge_metadata(&mut prev.metadata, ev.metadata.as_ref());
                    prev.timestamp = ev.timestamp.or(prev.timestamp);
                    continue;
                }
                last_snapshot_idx = None;
                out.push(ev.clone());
            }
            _ => {
                last_snapshot_idx = None;
                out.push(ev.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    // spec: CMP-026
    #[test]
    fn compact_resets_snapshot_across_intervening_events_and_subagents() {
        let mut s1 = AgUiEvent::state_snapshot(json!({ "v": 1 }), Some(1));
        s1.subagent_run_id = Some("sub-a".to_owned());
        let mut s2 = AgUiEvent::state_snapshot(json!({ "v": 2 }), Some(2));
        s2.subagent_run_id = Some("sub-b".to_owned());
        let mut d_b = AgUiEvent::state_delta(
            vec![json!({ "op": "replace", "path": "/v", "value": 3 })],
            Some(3),
        );
        d_b.subagent_run_id = Some("sub-b".to_owned());

        // Different subagent_run_id must NOT coalesce s1 and s2; d_b folds into adjacent s2.
        let out = compact_events(&[s1.clone(), s2, d_b]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].snapshot, Some(json!({ "v": 1 })));
        assert_eq!(out[1].snapshot, Some(json!({ "v": 3 })));

        // Intervening non-state event must block coalescing.
        let mid = AgUiEvent::text_message_content("m1", "hi", Some(2));
        let d_a = AgUiEvent::state_delta(
            vec![json!({ "op": "replace", "path": "/v", "value": 9 })],
            Some(3),
        );
        let out2 = compact_events(&[
            AgUiEvent::state_snapshot(json!({ "v": 1 }), Some(1)),
            mid,
            d_a,
        ]);
        assert_eq!(out2.len(), 3);
    }

    // spec: CMP-026
    #[test]
    fn compact_rejects_exponential_copy_and_excessive_patch_ops() {
        let mut ops = Vec::new();
        ops.push(json!({ "op": "add", "path": "/a0", "value": "x".repeat(1024) }));
        for i in 1..=20 {
            ops.push(json!({
                "op": "add",
                "path": format!("/a{i}"),
                "value": []
            }));
            ops.push(json!({
                "op": "copy",
                "from": format!("/a{}", i - 1),
                "path": format!("/a{i}/-")
            }));
            ops.push(json!({
                "op": "copy",
                "from": format!("/a{}", i - 1),
                "path": format!("/a{i}/-")
            }));
        }
        let snap = AgUiEvent::state_snapshot(json!({}), Some(1));
        let delta = AgUiEvent::state_delta(ops, Some(2));
        let out = compact_events(&[snap, delta]);
        assert_eq!(out.len(), 2, "exponential copy patch must not fold");

        let too_many: Vec<Value> = (0..=MAX_STATE_DELTA_OPS)
            .map(|i| json!({ "op": "add", "path": format!("/k{i}"), "value": 1 }))
            .collect();
        let out_many = compact_events(&[
            AgUiEvent::state_snapshot(json!({}), Some(1)),
            AgUiEvent::state_delta(too_many, Some(2)),
        ]);
        assert_eq!(out_many.len(), 2, "over-cap patch op list must not fold");
    }
}
