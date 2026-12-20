//! Untrusted content provenance, `<gap:untrusted>` spotlighting, and tag escaping (`VEC-006`, `VEC-011`, `SEC-083`).

use gap_core::snapshot::TrustTier;
use serde_json::{Map, Value, json};

/// Builds a GraphQL-compatible `Provenance` JSON object (`spec/02-gap-ql.md` §3, `VEC-006`, `VEC-011`).
///
/// For `searchByText`, `embedding_owner` MUST be `Some("upstream_backend")`.
#[must_use]
pub fn build_provenance(
    connector_id: &str,
    operation: &str,
    space: &str,
    desc_hash: &str,
    trust: TrustTier,
    embedding_owner: Option<&str>,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "source".to_owned(),
        Value::String(format!("{connector_id}/{operation}:{space}")),
    );
    if !desc_hash.is_empty() {
        map.insert("descHash".to_owned(), Value::String(desc_hash.to_owned()));
    }
    if let Some(owner) = embedding_owner {
        map.insert("embeddingOwner".to_owned(), Value::String(owner.to_owned()));
    }
    map.insert(
        "trust".to_owned(),
        Value::String(trust_tier_str(trust).to_owned()),
    );
    Value::Object(map)
}

/// Returns the canonical string form of [`TrustTier`].
#[must_use]
pub const fn trust_tier_str(trust: TrustTier) -> &'static str {
    match trust {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

/// Escapes case-insensitive `<gap:untrusted` and `</gap:untrusted` sequences inside `raw`
/// so untrusted vector payloads cannot forge spotlight delimiters (`SEC-083`, `VEC-011`).
#[must_use]
pub fn escape_spotlight_tags(raw: &str) -> String {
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

/// Wraps a retrieved vector payload in `<gap:untrusted source="...">...</gap:untrusted>` when `trust` is `T1` or `T2` (`VEC-011`, `SEC-083`).
#[must_use]
pub fn spotlight_payload(trust: TrustTier, source: &str, payload: &Value) -> String {
    let serialized = serde_json::to_string(payload).unwrap_or_else(|_| "null".to_owned());
    match trust {
        TrustTier::T0 => serialized,
        TrustTier::T1 | TrustTier::T2 => {
            let escaped_source = source
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let escaped_body = escape_spotlight_tags(&serialized);
            format!("<gap:untrusted source=\"{escaped_source}\">{escaped_body}</gap:untrusted>")
        }
    }
}

/// Attaches untrusted provenance metadata alongside a retrieved vector payload (`VEC-011`).
#[must_use]
pub fn tag_untrusted_payload(trust: TrustTier, source: &str, payload: Value) -> Value {
    json!({
        "untrusted": !matches!(trust, TrustTier::T0),
        "trust": trust_tier_str(trust),
        "source": source,
        "payload": payload,
    })
}
