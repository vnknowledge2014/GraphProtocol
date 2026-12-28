//! Exact (`confidence = 1.0`) LSP semantic edge records compatible with `gap-ngc-code` / `gap-store`
//! (`ING-060`, `KGR-005`, `LSP-001`).

use gap_store::{EdgeResolution, EdgeType, NewEdge, NodeId, Provenance};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::error::LspError;

/// Exact compiler-verified edge confidence (`1.0`, matching `gap-ngc-code`).
pub const EXACT_CONFIDENCE: f32 = 1.0;

/// Canonical edge predicate for call relationships (`gap-ngc-code::EDGE_CALLS`).
pub const EDGE_CALLS: &str = "CALLS";

/// Canonical edge predicate for reference relationships (`gap-ngc-code::EDGE_REFERENCES`).
pub const EDGE_REFERENCES: &str = "REFERENCES";

/// Canonical edge predicate for type inheritance (`gap-ngc-code::EDGE_EXTENDS`).
pub const EDGE_EXTENDS: &str = "EXTENDS";

/// Canonical edge predicate for interface/trait implementation (`gap-ngc-code::EDGE_IMPLEMENTS`).
pub const EDGE_IMPLEMENTS: &str = "IMPLEMENTS";

/// A compiler-resolved LSP edge carrying `Exact` provenance and `confidence = 1.0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LspSemanticEdge {
    /// Source node identifier compatible with `gap-store::NodeId`.
    pub from_node_id: String,
    /// Target node identifier compatible with `gap-store::NodeId`.
    pub to_node_id: String,
    /// Edge predicate (`CALLS`, `REFERENCES`, `EXTENDS`, `IMPLEMENTS`).
    pub edge_type: String,
    /// Workspace-relative source file path.
    pub source_file: String,
    /// 0-based LSP source line number.
    pub source_line: u32,
    /// 0-based LSP source UTF-16 character column.
    pub source_character: u32,
    /// Workspace-relative target file path.
    pub target_file: String,
    /// 0-based LSP target line number.
    pub target_line: u32,
    /// 0-based LSP target UTF-16 character column.
    pub target_character: u32,
    /// Always [`EdgeResolution::Exact`] for compiler-verified LSP results.
    pub resolution: EdgeResolution,
    /// Always `1.0` for compiler-verified LSP results.
    pub confidence: f32,
}

impl LspSemanticEdge {
    /// Constructs an `Exact` (`confidence = 1.0`) LSP semantic edge record.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn exact(
        from_node_id: impl Into<String>,
        to_node_id: impl Into<String>,
        edge_type: impl Into<String>,
        source_file: impl Into<String>,
        source_line: u32,
        source_character: u32,
        target_file: impl Into<String>,
        target_line: u32,
        target_character: u32,
    ) -> Self {
        Self {
            from_node_id: from_node_id.into(),
            to_node_id: to_node_id.into(),
            edge_type: edge_type.into(),
            source_file: source_file.into(),
            source_line,
            source_character,
            target_file: target_file.into(),
            target_line,
            target_character,
            resolution: EdgeResolution::Exact,
            confidence: EXACT_CONFIDENCE,
        }
    }

    /// Converts this record directly into a [`gap_store::NewEdge`] with `EdgeResolution::Exact`
    /// and `confidence = Some(1.0)` ready for persistence in `gap-store` / `gap-ngc-code`.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::Store`] if `from_node_id`, `to_node_id`, or `edge_type` fails
    /// `gap-store` identifier validation.
    pub fn to_store_edge(&self, mut provenance: Provenance) -> Result<NewEdge, LspError> {
        let from = NodeId::new(&self.from_node_id).map_err(|e| LspError::Store(e.to_string()))?;
        let to = NodeId::new(&self.to_node_id).map_err(|e| LspError::Store(e.to_string()))?;
        let edge_type =
            EdgeType::new(&self.edge_type).map_err(|e| LspError::Store(e.to_string()))?;
        if provenance.confidence.is_none() {
            provenance.confidence = Some(EXACT_CONFIDENCE);
        }
        let mut props = JsonMap::new();
        props.insert(
            "source_file".to_owned(),
            JsonValue::String(self.source_file.clone()),
        );
        props.insert(
            "source_line".to_owned(),
            JsonValue::Number(self.source_line.into()),
        );
        props.insert(
            "source_character".to_owned(),
            JsonValue::Number(self.source_character.into()),
        );
        props.insert(
            "target_file".to_owned(),
            JsonValue::String(self.target_file.clone()),
        );
        props.insert(
            "target_line".to_owned(),
            JsonValue::Number(self.target_line.into()),
        );
        props.insert(
            "target_character".to_owned(),
            JsonValue::Number(self.target_character.into()),
        );
        Ok(NewEdge {
            id: None,
            edge_type,
            from,
            to,
            props,
            confidence: Some(EXACT_CONFIDENCE),
            resolution: EdgeResolution::Exact,
            provenance,
        })
    }
}

/// Converts resolved LSP call-hierarchy locations (incoming or outgoing) into `Exact` (`1.0`)
/// [`LspSemanticEdge`] records keyed deterministically by `"{file}:{line}:{character}"`.
#[must_use]
pub fn edges_from_call_hierarchy(
    anchor_file: &str,
    anchor_line: u32,
    anchor_character: u32,
    direction: &str,
    items: &[JsonValue],
) -> Vec<LspSemanticEdge> {
    let anchor_id = location_node_id(anchor_file, anchor_line, anchor_character);
    let is_incoming = direction.eq_ignore_ascii_case("incoming");
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(target_file) = item.get("path").and_then(JsonValue::as_str) else {
            continue;
        };
        let target_line = item
            .get("line")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let target_char = item
            .get("character")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let peer_id = location_node_id(target_file, target_line, target_char);
        let edge = if is_incoming {
            LspSemanticEdge::exact(
                peer_id,
                anchor_id.clone(),
                EDGE_CALLS,
                target_file,
                target_line,
                target_char,
                anchor_file,
                anchor_line,
                anchor_character,
            )
        } else {
            LspSemanticEdge::exact(
                anchor_id.clone(),
                peer_id,
                EDGE_CALLS,
                anchor_file,
                anchor_line,
                anchor_character,
                target_file,
                target_line,
                target_char,
            )
        };
        out.push(edge);
    }
    out
}

/// Converts resolved LSP reference locations into `Exact` (`1.0`) `REFERENCES` edges pointing to
/// the anchor symbol location.
#[must_use]
pub fn edges_from_references(
    anchor_file: &str,
    anchor_line: u32,
    anchor_character: u32,
    locations: &[JsonValue],
) -> Vec<LspSemanticEdge> {
    let target_id = location_node_id(anchor_file, anchor_line, anchor_character);
    let mut out = Vec::with_capacity(locations.len());
    for loc in locations {
        let Some(src_file) = loc.get("path").and_then(JsonValue::as_str) else {
            continue;
        };
        let src_line = loc
            .get("line")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let src_char = loc
            .get("character")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let from_id = location_node_id(src_file, src_line, src_char);
        out.push(LspSemanticEdge::exact(
            from_id,
            target_id.clone(),
            EDGE_REFERENCES,
            src_file,
            src_line,
            src_char,
            anchor_file,
            anchor_line,
            anchor_character,
        ));
    }
    out
}

fn location_node_id(rel_path: &str, line: u32, character: u32) -> String {
    format!("lsp:{rel_path}:{line}:{character}")
}
