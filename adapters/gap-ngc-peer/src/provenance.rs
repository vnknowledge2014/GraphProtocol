//! Untrusted peer provenance, `<gap:untrusted>` spotlighting, and Rule-of-Two `A` taint helpers (`FED-005`, `FED-010`, `SEC-083`, `SEC-084`).

use gap_core::snapshot::TrustTier;
use serde_json::{Map, Value, json};

/// Rule-of-Two `A` (untrusted data) taint metadata attached to federated peer outputs (`FED-010`, `SEC-084`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTaintMetadata {
    /// Whether the peer payload originated from an untrusted or spotlighted tier (`T2` or `T1`).
    pub untrusted_data: bool,
    /// Effective trust tier of the peer (`T0`, `T1`, `T2`).
    pub trust_tier: TrustTier,
    /// Source peer node identifier.
    pub source_node_id: String,
    /// Locally recomputed BLAKE3 `desc_hash` of the peer description (`FED-005`).
    pub desc_hash: String,
    /// Whether downstream chained mutations must require human `ApprovalProof` (`SEC-084`, `TM-05`).
    pub requires_approval_for_mutation: bool,
}

impl PeerTaintMetadata {
    /// Constructs [`PeerTaintMetadata`] for `trust_tier`, escalating Rule-of-Two taint for `T2` and `T1` (`FED-010`, `SEC-084`).
    #[must_use]
    pub fn for_tier(
        trust_tier: TrustTier,
        source_node_id: impl Into<String>,
        desc_hash: impl Into<String>,
    ) -> Self {
        let untrusted = !matches!(trust_tier, TrustTier::T0);
        Self {
            untrusted_data: untrusted,
            trust_tier,
            source_node_id: source_node_id.into(),
            desc_hash: desc_hash.into(),
            requires_approval_for_mutation: untrusted,
        }
    }
}

/// Returns the canonical string label for [`TrustTier`].
#[must_use]
pub const fn trust_tier_str(trust: TrustTier) -> &'static str {
    match trust {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

/// Builds a GraphQL-compatible `Provenance` JSON object for a peer operation response (`FED-005`, `FED-010`).
#[must_use]
pub fn build_peer_provenance(
    peer_id: &str,
    operation: &str,
    desc_hash: &str,
    trust: TrustTier,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "source".to_owned(),
        Value::String(format!("peer:{peer_id}/{operation}")),
    );
    if !desc_hash.is_empty() {
        map.insert("descHash".to_owned(), Value::String(desc_hash.to_owned()));
    }
    map.insert(
        "trust".to_owned(),
        Value::String(trust_tier_str(trust).to_owned()),
    );
    Value::Object(map)
}

/// Escapes case-insensitive `<gap:untrusted` and `</gap:untrusted` sequences inside `raw`
/// so untrusted peer payloads cannot break out of spotlight delimiters (`SEC-083`, `FED-010`).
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

/// Wraps a peer payload in `<gap:untrusted source="...">...</gap:untrusted>` when `trust` is `T1` or `T2` (`FED-005`, `FED-010`, `SEC-083`).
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

/// Attaches untrusted provenance and Rule-of-Two taint flags alongside a peer payload (`FED-010`, `SEC-084`).
#[must_use]
pub fn tag_untrusted_payload(trust: TrustTier, source: &str, payload: Value) -> Value {
    let untrusted = !matches!(trust, TrustTier::T0);
    json!({
        "untrusted": untrusted,
        "taintedDataflow": untrusted,
        "trust": trust_tier_str(trust),
        "source": source,
        "payload": payload,
    })
}
