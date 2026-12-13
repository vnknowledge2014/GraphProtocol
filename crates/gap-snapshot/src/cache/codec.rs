//! Canonical RFC 8785 JCS envelope codec, BLAKE3 integrity digest, and optional signature
//! encoding/verification for [`super::SnapshotCache`] (`OPS-054`, `ADR-024`, `ADR-045`, `INV-09`).

use gap_core::clock::Timestamp;
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
use gap_core::snapshot::{
    BranchLimits, BranchStatus, BuildProvenance, CalibrationTable, Capabilities, CostHint,
    Endpoint, Example, OpKind, Protocol, SideEffect, TrustTier,
};
use gap_core::traits::ElementKind;
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::canonical::canonical_json;

use super::{
    CachedBranchDescriptor, CachedIndexCatalog, CachedIndexElementSummary,
    CachedOperationDescriptor, CachedPeerOrigin, CachedSnapshotMetadata, SnapshotCacheError,
    SnapshotCacheKey, SnapshotCacheMiss, SnapshotCacheSignature, SnapshotCacheSigner,
    SnapshotCacheVerifier, SnapshotSummary,
};

/// Current canonical on-disk cache envelope version (`OPS-054`).
pub const SNAPSHOT_CACHE_ENVELOPE_VERSION: u32 = 1;

/// Domain separation label bound into every canonical cache envelope hash and signature (`OPS-054`).
pub const SNAPSHOT_CACHE_DOMAIN_SEPARATOR: &str = "gap.snapshot.cache.envelope.v1";

const ENVELOPE_KEYS: &[&str] = &[
    "envelope_version",
    "key",
    "payload",
    "payload_blake3",
    "signature",
];

const KEY_KEYS: &[&str] = &[
    "tenant_id",
    "format_version",
    "branch_set_hash",
    "embedding_model_id",
];

const PAYLOAD_KEYS: &[&str] = &["summary", "branches", "index_catalog"];

const SUMMARY_KEYS: &[&str] = &[
    "tenant_id",
    "generation",
    "format_version",
    "branch_set_hash",
    "embedding_model_id",
    "policy_version",
    "branch_count",
    "operation_count",
    "group_count",
    "owned_field_count",
    "active_join_count",
    "indexed_element_count",
    "schema_digest",
    "ownership_digest",
    "joins_digest",
    "built_at",
    "built_by",
    "calibration",
];

const BRANCH_KEYS: &[&str] = &[
    "uid",
    "id",
    "protocol",
    "trust",
    "endpoint",
    "spec_hash",
    "pinned_desc_hash",
    "capabilities",
    "limits",
    "synopsis",
    "operations",
    "status",
    "node_categories",
    "edge_predicates",
    "subgraph_query",
];

const OPERATION_KEYS: &[&str] = &[
    "id",
    "group",
    "kind",
    "side_effect",
    "idempotent",
    "cost",
    "desc_hash",
    "sdl",
    "examples",
];

const INDEX_CATALOG_KEYS: &[&str] = &[
    "embedding_model_id",
    "element_count",
    "dense_vector_count",
    "catalog_digest",
    "elements",
];

const ELEMENT_KEYS: &[&str] = &[
    "element_id",
    "tenant_id",
    "kind",
    "branch_uid",
    "operation_id",
    "root_type",
    "field_name",
    "trust",
    "summary",
    "peer_origin",
];

const PEER_ORIGIN_KEYS: &[&str] = &[
    "node_id",
    "branch_id",
    "spec_hash",
    "desc_hash",
    "remote_operation",
    "embedding_owner",
];

const SIGNATURE_KEYS: &[&str] = &["algorithm", "key_id", "bytes"];

/// Encodes arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub(crate) fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_lower_hex_bytes(raw: &str, field: &'static str) -> Result<Vec<u8>, SnapshotCacheMiss> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` must be non-empty even-length lowercase hex"),
        });
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let Some(hi) = decode_hex_nibble(pair[0]) else {
            return Err(SnapshotCacheMiss::CorruptPayload {
                reason: format!("field `{field}` contains non-lowercase-hex character"),
            });
        };
        let Some(lo) = decode_hex_nibble(pair[1]) else {
            return Err(SnapshotCacheMiss::CorruptPayload {
                reason: format!("field `{field}` contains non-lowercase-hex character"),
            });
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_lower_hex_32(raw: &str, field: &'static str) -> Result<[u8; 32], SnapshotCacheMiss> {
    if raw.len() != 64 {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` must be 64 lowercase hex characters"),
        });
    }
    let vec = decode_lower_hex_bytes(raw, field)?;
    let arr: [u8; 32] = vec
        .try_into()
        .map_err(|_| SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` must decode to exactly 32 bytes"),
        })?;
    Ok(arr)
}

macro_rules! serialize_json {
    ($value:expr, $label:expr) => {
        serde_json::to_value($value).map_err(|err| {
            SnapshotCacheError::Codec(format!("failed to serialize `{}`: {err}", $label))
        })
    };
}

macro_rules! deserialize_json {
    ($ty:ty, $val:expr, $context:expr) => {
        serde_json::from_value::<$ty>($val.clone()).map_err(|err| {
            SnapshotCacheMiss::CorruptPayload {
                reason: format!("failed to parse `{}`: {err}", $context),
            }
        })
    };
}

pub(crate) fn key_to_json(key: &SnapshotCacheKey) -> Result<JsonValue, SnapshotCacheError> {
    let mut map = JsonMap::new();
    map.insert(
        "tenant_id".to_owned(),
        serialize_json!(&key.tenant_id, "key.tenant_id")?,
    );
    map.insert(
        "format_version".to_owned(),
        JsonValue::Number(key.format_version.into()),
    );
    map.insert(
        "branch_set_hash".to_owned(),
        JsonValue::String(encode_lower_hex(&key.branch_set_hash)),
    );
    map.insert(
        "embedding_model_id".to_owned(),
        match &key.embedding_model_id {
            Some(model_id) => JsonValue::String(model_id.clone()),
            None => JsonValue::Null,
        },
    );
    Ok(JsonValue::Object(map))
}

fn summary_to_json(summary: &SnapshotSummary) -> Result<JsonValue, SnapshotCacheError> {
    let calibration_val = match &summary.calibration {
        Some(cal) => {
            if !cal.temperature.is_finite()
                || !cal.abstention_threshold.is_finite()
                || cal.quantile_scores.iter().any(|q| !q.is_finite())
            {
                return Err(SnapshotCacheError::Canonical(
                    crate::canonical::CanonicalError::NonFiniteNumber,
                ));
            }
            serialize_json!(cal, "summary.calibration")?
        }
        None => JsonValue::Null,
    };

    let mut map = JsonMap::new();
    map.insert(
        "tenant_id".to_owned(),
        serialize_json!(&summary.tenant_id, "summary.tenant_id")?,
    );
    map.insert(
        "generation".to_owned(),
        JsonValue::Number(summary.generation.into()),
    );
    map.insert(
        "format_version".to_owned(),
        JsonValue::Number(summary.format_version.into()),
    );
    map.insert(
        "branch_set_hash".to_owned(),
        JsonValue::String(encode_lower_hex(&summary.branch_set_hash)),
    );
    map.insert(
        "embedding_model_id".to_owned(),
        match &summary.embedding_model_id {
            Some(model_id) => JsonValue::String(model_id.clone()),
            None => JsonValue::Null,
        },
    );
    map.insert(
        "policy_version".to_owned(),
        JsonValue::Number(summary.policy_version.into()),
    );
    map.insert(
        "branch_count".to_owned(),
        JsonValue::Number((summary.branch_count as u64).into()),
    );
    map.insert(
        "operation_count".to_owned(),
        JsonValue::Number((summary.operation_count as u64).into()),
    );
    map.insert(
        "group_count".to_owned(),
        JsonValue::Number((summary.group_count as u64).into()),
    );
    map.insert(
        "owned_field_count".to_owned(),
        JsonValue::Number((summary.owned_field_count as u64).into()),
    );
    map.insert(
        "active_join_count".to_owned(),
        JsonValue::Number((summary.active_join_count as u64).into()),
    );
    map.insert(
        "indexed_element_count".to_owned(),
        JsonValue::Number((summary.indexed_element_count as u64).into()),
    );
    map.insert(
        "schema_digest".to_owned(),
        JsonValue::String(encode_lower_hex(&summary.schema_digest)),
    );
    map.insert(
        "ownership_digest".to_owned(),
        JsonValue::String(encode_lower_hex(&summary.ownership_digest)),
    );
    map.insert(
        "joins_digest".to_owned(),
        JsonValue::String(encode_lower_hex(&summary.joins_digest)),
    );
    map.insert(
        "built_at".to_owned(),
        serialize_json!(&summary.built_at, "summary.built_at")?,
    );
    map.insert(
        "built_by".to_owned(),
        serialize_json!(&summary.built_by, "summary.built_by")?,
    );
    map.insert("calibration".to_owned(), calibration_val);
    Ok(JsonValue::Object(map))
}

fn operation_to_json(op: &CachedOperationDescriptor) -> Result<JsonValue, SnapshotCacheError> {
    let mut map = JsonMap::new();
    map.insert("id".to_owned(), serialize_json!(&op.id, "op.id")?);
    map.insert("group".to_owned(), serialize_json!(&op.group, "op.group")?);
    map.insert("kind".to_owned(), serialize_json!(&op.kind, "op.kind")?);
    map.insert(
        "side_effect".to_owned(),
        serialize_json!(&op.side_effect, "op.side_effect")?,
    );
    map.insert("idempotent".to_owned(), JsonValue::Bool(op.idempotent));
    map.insert("cost".to_owned(), serialize_json!(&op.cost, "op.cost")?);
    map.insert(
        "desc_hash".to_owned(),
        JsonValue::String(encode_lower_hex(&op.desc_hash)),
    );
    map.insert("sdl".to_owned(), JsonValue::String(op.sdl.clone()));
    map.insert(
        "examples".to_owned(),
        serialize_json!(&op.examples, "op.examples")?,
    );
    Ok(JsonValue::Object(map))
}

fn branch_to_json(branch: &CachedBranchDescriptor) -> Result<JsonValue, SnapshotCacheError> {
    let mut ops = Vec::with_capacity(branch.operations.len());
    for op in &branch.operations {
        ops.push(operation_to_json(op)?);
    }

    let mut map = JsonMap::new();
    map.insert(
        "uid".to_owned(),
        serialize_json!(&branch.uid, "branch.uid")?,
    );
    map.insert("id".to_owned(), serialize_json!(&branch.id, "branch.id")?);
    map.insert(
        "protocol".to_owned(),
        serialize_json!(&branch.protocol, "branch.protocol")?,
    );
    map.insert(
        "trust".to_owned(),
        serialize_json!(&branch.trust, "branch.trust")?,
    );
    map.insert(
        "endpoint".to_owned(),
        serialize_json!(&branch.endpoint, "branch.endpoint")?,
    );
    map.insert(
        "spec_hash".to_owned(),
        JsonValue::String(encode_lower_hex(&branch.spec_hash)),
    );
    map.insert(
        "pinned_desc_hash".to_owned(),
        JsonValue::String(encode_lower_hex(&branch.pinned_desc_hash)),
    );
    map.insert(
        "capabilities".to_owned(),
        serialize_json!(&branch.capabilities, "branch.capabilities")?,
    );
    map.insert(
        "limits".to_owned(),
        serialize_json!(&branch.limits, "branch.limits")?,
    );
    map.insert(
        "synopsis".to_owned(),
        JsonValue::String(branch.synopsis.clone()),
    );
    map.insert("operations".to_owned(), JsonValue::Array(ops));
    map.insert(
        "status".to_owned(),
        serialize_json!(&branch.status, "branch.status")?,
    );
    map.insert(
        "node_categories".to_owned(),
        JsonValue::Array(
            branch
                .node_categories
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    map.insert(
        "edge_predicates".to_owned(),
        JsonValue::Array(
            branch
                .edge_predicates
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    map.insert(
        "subgraph_query".to_owned(),
        JsonValue::Bool(branch.subgraph_query),
    );
    Ok(JsonValue::Object(map))
}

fn peer_origin_to_json(origin: &CachedPeerOrigin) -> JsonValue {
    let mut map = JsonMap::new();
    map.insert(
        "node_id".to_owned(),
        JsonValue::String(origin.node_id.clone()),
    );
    map.insert(
        "branch_id".to_owned(),
        JsonValue::String(origin.branch_id.clone()),
    );
    map.insert(
        "spec_hash".to_owned(),
        JsonValue::String(origin.spec_hash.clone()),
    );
    map.insert(
        "desc_hash".to_owned(),
        JsonValue::String(origin.desc_hash.clone()),
    );
    map.insert(
        "remote_operation".to_owned(),
        JsonValue::String(origin.remote_operation.clone()),
    );
    map.insert(
        "embedding_owner".to_owned(),
        match &origin.embedding_owner {
            Some(owner) => JsonValue::String(owner.clone()),
            None => JsonValue::Null,
        },
    );
    JsonValue::Object(map)
}

pub(crate) fn element_summary_to_json(
    elem: &CachedIndexElementSummary,
) -> Result<JsonValue, SnapshotCacheError> {
    let mut map = JsonMap::new();
    map.insert(
        "element_id".to_owned(),
        JsonValue::String(elem.element_id.clone()),
    );
    map.insert(
        "tenant_id".to_owned(),
        serialize_json!(&elem.tenant_id, "element.tenant_id")?,
    );
    map.insert(
        "kind".to_owned(),
        serialize_json!(&elem.kind, "element.kind")?,
    );
    map.insert(
        "branch_uid".to_owned(),
        serialize_json!(&elem.branch_uid, "element.branch_uid")?,
    );
    map.insert(
        "operation_id".to_owned(),
        match &elem.operation_id {
            Some(op_id) => serialize_json!(op_id, "element.operation_id")?,
            None => JsonValue::Null,
        },
    );
    map.insert(
        "root_type".to_owned(),
        JsonValue::String(elem.root_type.clone()),
    );
    map.insert(
        "field_name".to_owned(),
        JsonValue::String(elem.field_name.clone()),
    );
    map.insert(
        "trust".to_owned(),
        serialize_json!(&elem.trust, "element.trust")?,
    );
    map.insert(
        "summary".to_owned(),
        JsonValue::String(elem.summary.clone()),
    );
    map.insert(
        "peer_origin".to_owned(),
        match &elem.peer_origin {
            Some(origin) => peer_origin_to_json(origin),
            None => JsonValue::Null,
        },
    );
    Ok(JsonValue::Object(map))
}

fn index_catalog_to_json(catalog: &CachedIndexCatalog) -> Result<JsonValue, SnapshotCacheError> {
    let mut elements = Vec::with_capacity(catalog.elements.len());
    for elem in &catalog.elements {
        elements.push(element_summary_to_json(elem)?);
    }

    let mut map = JsonMap::new();
    map.insert(
        "embedding_model_id".to_owned(),
        match &catalog.embedding_model_id {
            Some(model_id) => JsonValue::String(model_id.clone()),
            None => JsonValue::Null,
        },
    );
    map.insert(
        "element_count".to_owned(),
        JsonValue::Number((catalog.element_count as u64).into()),
    );
    map.insert(
        "dense_vector_count".to_owned(),
        JsonValue::Number((catalog.dense_vector_count as u64).into()),
    );
    map.insert(
        "catalog_digest".to_owned(),
        JsonValue::String(encode_lower_hex(&catalog.catalog_digest)),
    );
    map.insert("elements".to_owned(), JsonValue::Array(elements));
    Ok(JsonValue::Object(map))
}

fn metadata_to_json(meta: &CachedSnapshotMetadata) -> Result<JsonValue, SnapshotCacheError> {
    let mut branches = Vec::with_capacity(meta.branches.len());
    for branch in &meta.branches {
        branches.push(branch_to_json(branch)?);
    }

    let mut map = JsonMap::new();
    map.insert("summary".to_owned(), summary_to_json(&meta.summary)?);
    map.insert("branches".to_owned(), JsonValue::Array(branches));
    map.insert(
        "index_catalog".to_owned(),
        index_catalog_to_json(&meta.index_catalog)?,
    );
    Ok(JsonValue::Object(map))
}

fn canonical_signed_payload_bytes(
    key_val: &JsonValue,
    payload_val: &JsonValue,
) -> Result<Vec<u8>, SnapshotCacheError> {
    let mut signed_doc = JsonMap::new();
    signed_doc.insert(
        "domain".to_owned(),
        JsonValue::String(SNAPSHOT_CACHE_DOMAIN_SEPARATOR.to_owned()),
    );
    signed_doc.insert(
        "envelope_version".to_owned(),
        JsonValue::Number(SNAPSHOT_CACHE_ENVELOPE_VERSION.into()),
    );
    signed_doc.insert("key".to_owned(), key_val.clone());
    signed_doc.insert("payload".to_owned(), payload_val.clone());
    let canonical = canonical_json(&JsonValue::Object(signed_doc))?;
    Ok(canonical.into_bytes())
}

pub(crate) fn encode_envelope(
    metadata: &CachedSnapshotMetadata,
    signer: Option<&dyn SnapshotCacheSigner>,
) -> Result<Vec<u8>, SnapshotCacheError> {
    let key = metadata.cache_key();
    let key_val = key_to_json(&key)?;
    let payload_val = metadata_to_json(metadata)?;
    let canonical_payload = canonical_signed_payload_bytes(&key_val, &payload_val)?;
    let payload_blake3: [u8; 32] = *blake3::hash(&canonical_payload).as_bytes();

    let signature_val = match signer {
        Some(hook) => {
            let sig = hook.sign(&canonical_payload)?;
            if sig.algorithm.trim().is_empty() || sig.bytes.is_empty() {
                return Err(SnapshotCacheError::Signature(
                    "snapshot cache signer produced empty algorithm or signature bytes".to_owned(),
                ));
            }
            let mut sig_map = JsonMap::new();
            sig_map.insert("algorithm".to_owned(), JsonValue::String(sig.algorithm));
            sig_map.insert(
                "key_id".to_owned(),
                match sig.key_id {
                    Some(kid) => JsonValue::String(kid),
                    None => JsonValue::Null,
                },
            );
            sig_map.insert(
                "bytes".to_owned(),
                JsonValue::String(encode_lower_hex(&sig.bytes)),
            );
            JsonValue::Object(sig_map)
        }
        None => JsonValue::Null,
    };

    let mut outer = JsonMap::new();
    outer.insert(
        "envelope_version".to_owned(),
        JsonValue::Number(SNAPSHOT_CACHE_ENVELOPE_VERSION.into()),
    );
    outer.insert("key".to_owned(), key_val);
    outer.insert("payload".to_owned(), payload_val);
    outer.insert(
        "payload_blake3".to_owned(),
        JsonValue::String(encode_lower_hex(&payload_blake3)),
    );
    outer.insert("signature".to_owned(), signature_val);

    let encoded = canonical_json(&JsonValue::Object(outer))?;
    Ok(encoded.into_bytes())
}

fn as_strict_object<'a>(
    value: &'a JsonValue,
    allowed_keys: &[&str],
    context: &'static str,
) -> Result<&'a JsonMap<String, JsonValue>, SnapshotCacheMiss> {
    let Some(map) = value.as_object() else {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!("expected JSON object for `{context}`"),
        });
    };
    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(SnapshotCacheMiss::CorruptPayload {
                reason: format!("unexpected unknown field `{key}` in `{context}`"),
            });
        }
    }
    Ok(map)
}

fn require_field<'a>(
    map: &'a JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<&'a JsonValue, SnapshotCacheMiss> {
    map.get(field)
        .ok_or_else(|| SnapshotCacheMiss::CorruptPayload {
            reason: format!("missing required field `{field}` in `{context}`"),
        })
}

fn require_string<'a>(
    map: &'a JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<&'a str, SnapshotCacheMiss> {
    require_field(map, field, context)?
        .as_str()
        .ok_or_else(|| SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` in `{context}` must be a string"),
        })
}

fn require_opt_string(
    map: &JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<Option<String>, SnapshotCacheMiss> {
    match require_field(map, field, context)? {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` in `{context}` must be string or null"),
        }),
    }
}

fn require_bool(
    map: &JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<bool, SnapshotCacheMiss> {
    require_field(map, field, context)?
        .as_bool()
        .ok_or_else(|| SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` in `{context}` must be a boolean"),
        })
}

fn require_u64(
    map: &JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<u64, SnapshotCacheMiss> {
    require_field(map, field, context)?
        .as_u64()
        .ok_or_else(|| SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` in `{context}` must be an unsigned integer"),
        })
}

fn require_u32(
    map: &JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<u32, SnapshotCacheMiss> {
    let raw = require_u64(map, field, context)?;
    u32::try_from(raw).map_err(|_| SnapshotCacheMiss::CorruptPayload {
        reason: format!("field `{field}` in `{context}` exceeds u32::MAX"),
    })
}

fn require_usize(
    map: &JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<usize, SnapshotCacheMiss> {
    let raw = require_u64(map, field, context)?;
    usize::try_from(raw).map_err(|_| SnapshotCacheMiss::CorruptPayload {
        reason: format!("field `{field}` in `{context}` exceeds usize::MAX"),
    })
}

fn require_array<'a>(
    map: &'a JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<&'a [JsonValue], SnapshotCacheMiss> {
    require_field(map, field, context)?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| SnapshotCacheMiss::CorruptPayload {
            reason: format!("field `{field}` in `{context}` must be an array"),
        })
}

fn require_string_vec(
    map: &JsonMap<String, JsonValue>,
    field: &'static str,
    context: &'static str,
) -> Result<Vec<String>, SnapshotCacheMiss> {
    let items = require_array(map, field, context)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(SnapshotCacheMiss::CorruptPayload {
                reason: format!("array `{field}` in `{context}` must contain strings only"),
            });
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn decode_signature(val: &JsonValue) -> Result<Option<SnapshotCacheSignature>, SnapshotCacheMiss> {
    if val.is_null() {
        return Ok(None);
    }
    let map = as_strict_object(val, SIGNATURE_KEYS, "signature")?;
    let algorithm = require_string(map, "algorithm", "signature")?.to_owned();
    if algorithm.trim().is_empty() {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: "signature.algorithm must not be empty".to_owned(),
        });
    }
    let key_id = require_opt_string(map, "key_id", "signature")?;
    let bytes_hex = require_string(map, "bytes", "signature")?;
    let bytes = decode_lower_hex_bytes(bytes_hex, "signature.bytes")?;
    Ok(Some(SnapshotCacheSignature {
        algorithm,
        key_id,
        bytes,
    }))
}

fn decode_key(val: &JsonValue) -> Result<SnapshotCacheKey, SnapshotCacheMiss> {
    let map = as_strict_object(val, KEY_KEYS, "key")?;
    let tenant_id: TenantId = deserialize_json!(
        TenantId,
        require_field(map, "tenant_id", "key")?,
        "key.tenant_id"
    )?;
    let format_version = require_u32(map, "format_version", "key")?;
    let branch_set_hash = decode_lower_hex_32(
        require_string(map, "branch_set_hash", "key")?,
        "key.branch_set_hash",
    )?;
    let embedding_model_id = require_opt_string(map, "embedding_model_id", "key")?;
    Ok(SnapshotCacheKey {
        tenant_id,
        format_version,
        branch_set_hash,
        embedding_model_id,
    })
}

fn decode_summary(val: &JsonValue) -> Result<SnapshotSummary, SnapshotCacheMiss> {
    let map = as_strict_object(val, SUMMARY_KEYS, "summary")?;
    let tenant_id: TenantId = deserialize_json!(
        TenantId,
        require_field(map, "tenant_id", "summary")?,
        "summary.tenant_id"
    )?;
    let generation = require_u64(map, "generation", "summary")?;
    let format_version = require_u32(map, "format_version", "summary")?;
    let branch_set_hash = decode_lower_hex_32(
        require_string(map, "branch_set_hash", "summary")?,
        "summary.branch_set_hash",
    )?;
    let embedding_model_id = require_opt_string(map, "embedding_model_id", "summary")?;
    let policy_version = require_u64(map, "policy_version", "summary")?;
    let branch_count = require_usize(map, "branch_count", "summary")?;
    let operation_count = require_usize(map, "operation_count", "summary")?;
    let group_count = require_usize(map, "group_count", "summary")?;
    let owned_field_count = require_usize(map, "owned_field_count", "summary")?;
    let active_join_count = require_usize(map, "active_join_count", "summary")?;
    let indexed_element_count = require_usize(map, "indexed_element_count", "summary")?;
    let schema_digest = decode_lower_hex_32(
        require_string(map, "schema_digest", "summary")?,
        "summary.schema_digest",
    )?;
    let ownership_digest = decode_lower_hex_32(
        require_string(map, "ownership_digest", "summary")?,
        "summary.ownership_digest",
    )?;
    let joins_digest = decode_lower_hex_32(
        require_string(map, "joins_digest", "summary")?,
        "summary.joins_digest",
    )?;
    let built_at: Timestamp = deserialize_json!(
        Timestamp,
        require_field(map, "built_at", "summary")?,
        "summary.built_at"
    )?;
    let built_by: BuildProvenance = deserialize_json!(
        BuildProvenance,
        require_field(map, "built_by", "summary")?,
        "summary.built_by"
    )?;
    let cal_val = require_field(map, "calibration", "summary")?;
    let calibration: Option<CalibrationTable> = if cal_val.is_null() {
        None
    } else {
        Some(deserialize_json!(
            CalibrationTable,
            cal_val,
            "summary.calibration"
        )?)
    };

    Ok(SnapshotSummary {
        tenant_id,
        generation,
        format_version,
        branch_set_hash,
        embedding_model_id,
        policy_version,
        branch_count,
        operation_count,
        group_count,
        owned_field_count,
        active_join_count,
        indexed_element_count,
        schema_digest,
        ownership_digest,
        joins_digest,
        built_at,
        built_by,
        calibration,
    })
}

fn decode_operation(val: &JsonValue) -> Result<CachedOperationDescriptor, SnapshotCacheMiss> {
    let map = as_strict_object(val, OPERATION_KEYS, "operation")?;
    let id: OperationId = deserialize_json!(
        OperationId,
        require_field(map, "id", "operation")?,
        "operation.id"
    )?;
    let group: GroupId = deserialize_json!(
        GroupId,
        require_field(map, "group", "operation")?,
        "operation.group"
    )?;
    let kind: OpKind = deserialize_json!(
        OpKind,
        require_field(map, "kind", "operation")?,
        "operation.kind"
    )?;
    let side_effect: SideEffect = deserialize_json!(
        SideEffect,
        require_field(map, "side_effect", "operation")?,
        "operation.side_effect"
    )?;
    let idempotent = require_bool(map, "idempotent", "operation")?;
    let cost: CostHint = deserialize_json!(
        CostHint,
        require_field(map, "cost", "operation")?,
        "operation.cost"
    )?;
    let desc_hash = decode_lower_hex_32(
        require_string(map, "desc_hash", "operation")?,
        "operation.desc_hash",
    )?;
    let sdl = require_string(map, "sdl", "operation")?.to_owned();
    let examples: Vec<Example> = deserialize_json!(
        Vec<Example>,
        require_field(map, "examples", "operation")?,
        "operation.examples"
    )?;

    Ok(CachedOperationDescriptor {
        id,
        group,
        kind,
        side_effect,
        idempotent,
        cost,
        desc_hash,
        sdl,
        examples,
    })
}

fn decode_branch(val: &JsonValue) -> Result<CachedBranchDescriptor, SnapshotCacheMiss> {
    let map = as_strict_object(val, BRANCH_KEYS, "branch")?;
    let uid: BranchUid = deserialize_json!(
        BranchUid,
        require_field(map, "uid", "branch")?,
        "branch.uid"
    )?;
    let id: BranchId =
        deserialize_json!(BranchId, require_field(map, "id", "branch")?, "branch.id")?;
    let protocol: Protocol = deserialize_json!(
        Protocol,
        require_field(map, "protocol", "branch")?,
        "branch.protocol"
    )?;
    let trust: TrustTier = deserialize_json!(
        TrustTier,
        require_field(map, "trust", "branch")?,
        "branch.trust"
    )?;
    let endpoint: Endpoint = deserialize_json!(
        Endpoint,
        require_field(map, "endpoint", "branch")?,
        "branch.endpoint"
    )?;
    let spec_hash = decode_lower_hex_32(
        require_string(map, "spec_hash", "branch")?,
        "branch.spec_hash",
    )?;
    let pinned_desc_hash = decode_lower_hex_32(
        require_string(map, "pinned_desc_hash", "branch")?,
        "branch.pinned_desc_hash",
    )?;
    let capabilities: Capabilities = deserialize_json!(
        Capabilities,
        require_field(map, "capabilities", "branch")?,
        "branch.capabilities"
    )?;
    let limits: BranchLimits = deserialize_json!(
        BranchLimits,
        require_field(map, "limits", "branch")?,
        "branch.limits"
    )?;
    let synopsis = require_string(map, "synopsis", "branch")?.to_owned();
    let op_vals = require_array(map, "operations", "branch")?;
    let mut operations = Vec::with_capacity(op_vals.len());
    for op_val in op_vals {
        operations.push(decode_operation(op_val)?);
    }
    let status: BranchStatus = deserialize_json!(
        BranchStatus,
        require_field(map, "status", "branch")?,
        "branch.status"
    )?;
    let node_categories = require_string_vec(map, "node_categories", "branch")?;
    let edge_predicates = require_string_vec(map, "edge_predicates", "branch")?;
    let subgraph_query = require_bool(map, "subgraph_query", "branch")?;

    Ok(CachedBranchDescriptor {
        uid,
        id,
        protocol,
        trust,
        endpoint,
        spec_hash,
        pinned_desc_hash,
        capabilities,
        limits,
        synopsis,
        operations,
        status,
        node_categories,
        edge_predicates,
        subgraph_query,
    })
}

fn decode_peer_origin(val: &JsonValue) -> Result<CachedPeerOrigin, SnapshotCacheMiss> {
    let map = as_strict_object(val, PEER_ORIGIN_KEYS, "peer_origin")?;
    Ok(CachedPeerOrigin {
        node_id: require_string(map, "node_id", "peer_origin")?.to_owned(),
        branch_id: require_string(map, "branch_id", "peer_origin")?.to_owned(),
        spec_hash: require_string(map, "spec_hash", "peer_origin")?.to_owned(),
        desc_hash: require_string(map, "desc_hash", "peer_origin")?.to_owned(),
        remote_operation: require_string(map, "remote_operation", "peer_origin")?.to_owned(),
        embedding_owner: require_opt_string(map, "embedding_owner", "peer_origin")?,
    })
}

fn decode_element(val: &JsonValue) -> Result<CachedIndexElementSummary, SnapshotCacheMiss> {
    let map = as_strict_object(val, ELEMENT_KEYS, "element")?;
    let element_id = require_string(map, "element_id", "element")?.to_owned();
    let tenant_id: TenantId = deserialize_json!(
        TenantId,
        require_field(map, "tenant_id", "element")?,
        "element.tenant_id"
    )?;
    let kind: ElementKind = deserialize_json!(
        ElementKind,
        require_field(map, "kind", "element")?,
        "element.kind"
    )?;
    let branch_uid: BranchUid = deserialize_json!(
        BranchUid,
        require_field(map, "branch_uid", "element")?,
        "element.branch_uid"
    )?;
    let op_val = require_field(map, "operation_id", "element")?;
    let operation_id: Option<OperationId> = if op_val.is_null() {
        None
    } else {
        Some(deserialize_json!(
            OperationId,
            op_val,
            "element.operation_id"
        )?)
    };
    let root_type = require_string(map, "root_type", "element")?.to_owned();
    let field_name = require_string(map, "field_name", "element")?.to_owned();
    let trust: TrustTier = deserialize_json!(
        TrustTier,
        require_field(map, "trust", "element")?,
        "element.trust"
    )?;
    let summary = require_string(map, "summary", "element")?.to_owned();
    let peer_val = require_field(map, "peer_origin", "element")?;
    let peer_origin = if peer_val.is_null() {
        None
    } else {
        Some(decode_peer_origin(peer_val)?)
    };

    Ok(CachedIndexElementSummary {
        element_id,
        tenant_id,
        kind,
        branch_uid,
        operation_id,
        root_type,
        field_name,
        trust,
        summary,
        peer_origin,
    })
}

fn decode_index_catalog(val: &JsonValue) -> Result<CachedIndexCatalog, SnapshotCacheMiss> {
    let map = as_strict_object(val, INDEX_CATALOG_KEYS, "index_catalog")?;
    let embedding_model_id = require_opt_string(map, "embedding_model_id", "index_catalog")?;
    let element_count = require_usize(map, "element_count", "index_catalog")?;
    let dense_vector_count = require_usize(map, "dense_vector_count", "index_catalog")?;
    let catalog_digest = decode_lower_hex_32(
        require_string(map, "catalog_digest", "index_catalog")?,
        "index_catalog.catalog_digest",
    )?;
    let elem_vals = require_array(map, "elements", "index_catalog")?;
    let mut elements = Vec::with_capacity(elem_vals.len());
    for elem_val in elem_vals {
        elements.push(decode_element(elem_val)?);
    }

    Ok(CachedIndexCatalog {
        embedding_model_id,
        element_count,
        dense_vector_count,
        catalog_digest,
        elements,
    })
}

fn decode_metadata(val: &JsonValue) -> Result<CachedSnapshotMetadata, SnapshotCacheMiss> {
    let map = as_strict_object(val, PAYLOAD_KEYS, "payload")?;
    let summary = decode_summary(require_field(map, "summary", "payload")?)?;
    let branch_vals = require_array(map, "branches", "payload")?;
    let mut branches = Vec::with_capacity(branch_vals.len());
    for b_val in branch_vals {
        branches.push(decode_branch(b_val)?);
    }
    let index_catalog = decode_index_catalog(require_field(map, "index_catalog", "payload")?)?;
    Ok(CachedSnapshotMetadata {
        summary,
        branches,
        index_catalog,
    })
}

fn check_key_binding(
    expected: &SnapshotCacheKey,
    found_tenant: &TenantId,
    found_format_version: u32,
    found_branch_set_hash: [u8; 32],
    found_embedding_model_id: &Option<String>,
) -> Result<(), SnapshotCacheMiss> {
    if found_tenant != &expected.tenant_id {
        return Err(SnapshotCacheMiss::TenantMismatch {
            expected: expected.tenant_id.to_string(),
            found: found_tenant.to_string(),
        });
    }
    if found_format_version != expected.format_version {
        return Err(SnapshotCacheMiss::FormatVersionMismatch {
            expected: expected.format_version,
            found: found_format_version,
        });
    }
    if found_branch_set_hash != expected.branch_set_hash {
        return Err(SnapshotCacheMiss::BranchSetMismatch);
    }
    if found_embedding_model_id != &expected.embedding_model_id {
        return Err(SnapshotCacheMiss::EmbeddingModelMismatch {
            expected: expected.embedding_model_id.clone(),
            found: found_embedding_model_id.clone(),
        });
    }
    Ok(())
}

pub(crate) fn decode_and_verify_envelope(
    expected_key: &SnapshotCacheKey,
    raw_bytes: &[u8],
    verifier: Option<&dyn SnapshotCacheVerifier>,
    require_signature: bool,
) -> Result<CachedSnapshotMetadata, SnapshotCacheMiss> {
    let root: JsonValue =
        serde_json::from_slice(raw_bytes).map_err(|err| SnapshotCacheMiss::CorruptPayload {
            reason: format!("invalid JSON envelope: {err}"),
        })?;
    let root_map = as_strict_object(&root, ENVELOPE_KEYS, "envelope")?;

    let env_version = require_u32(root_map, "envelope_version", "envelope")?;
    if env_version != SNAPSHOT_CACHE_ENVELOPE_VERSION {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!(
                "unsupported snapshot cache envelope_version {env_version} (expected {SNAPSHOT_CACHE_ENVELOPE_VERSION})"
            ),
        });
    }

    let expected_blake3 = decode_lower_hex_32(
        require_string(root_map, "payload_blake3", "envelope")?,
        "payload_blake3",
    )?;
    let key_val = require_field(root_map, "key", "envelope")?;
    let payload_val = require_field(root_map, "payload", "envelope")?;

    let canonical_payload =
        canonical_signed_payload_bytes(key_val, payload_val).map_err(|err| {
            SnapshotCacheMiss::CorruptPayload {
                reason: format!("failed to canonicalize snapshot cache envelope: {err}"),
            }
        })?;

    // Constant-time BLAKE3 comparison via `blake3::Hash::eq` BEFORE trusting any inner fields.
    let actual_hash = blake3::hash(&canonical_payload);
    if actual_hash != blake3::Hash::from_bytes(expected_blake3) {
        return Err(SnapshotCacheMiss::IntegrityMismatch);
    }

    let parsed_sig = match root_map.get("signature") {
        Some(sig_val) => decode_signature(sig_val)?,
        None => None,
    };

    if require_signature {
        let Some(hook) = verifier else {
            return Err(SnapshotCacheMiss::InvalidSignature {
                reason: "signature required in prod but no verifier is configured".to_owned(),
            });
        };
        let Some(sig) = parsed_sig.as_ref() else {
            return Err(SnapshotCacheMiss::InvalidSignature {
                reason: "missing required gateway signature".to_owned(),
            });
        };
        if let Err(err) = hook.verify(&canonical_payload, sig) {
            return Err(SnapshotCacheMiss::InvalidSignature {
                reason: err.to_string(),
            });
        }
    } else if let (Some(hook), Some(sig)) = (verifier, parsed_sig.as_ref())
        && let Err(err) = hook.verify(&canonical_payload, sig)
    {
        return Err(SnapshotCacheMiss::InvalidSignature {
            reason: err.to_string(),
        });
    }

    let env_key = decode_key(key_val)?;
    check_key_binding(
        expected_key,
        &env_key.tenant_id,
        env_key.format_version,
        env_key.branch_set_hash,
        &env_key.embedding_model_id,
    )?;

    let metadata = decode_metadata(payload_val)?;
    check_key_binding(
        expected_key,
        &metadata.summary.tenant_id,
        metadata.summary.format_version,
        metadata.summary.branch_set_hash,
        &metadata.summary.embedding_model_id,
    )?;

    if metadata.index_catalog.embedding_model_id != expected_key.embedding_model_id {
        return Err(SnapshotCacheMiss::EmbeddingModelMismatch {
            expected: expected_key.embedding_model_id.clone(),
            found: metadata.index_catalog.embedding_model_id,
        });
    }

    metadata.validate_for_miss()?;
    Ok(metadata)
}
