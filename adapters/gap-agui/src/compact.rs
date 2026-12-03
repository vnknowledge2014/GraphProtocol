//! AG-UI v1.0 stream compaction (`ag-ui-protocol/ag-ui` Serialization, `CMP-026`).

use serde_json::{Map, Value};

use crate::events::{AgUiEvent, EventType};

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
    let mut staged = snapshot.clone();
    for op in ops {
        if apply_single_patch_op(&mut staged, op).is_none() {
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
            _ => out.push(ev.clone()),
        }
    }
    out
}
