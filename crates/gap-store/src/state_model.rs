//! Shared pure-Rust transactional state model for distributed and Surreal backends (`INV-09`).
//!
//! Centralizes the temporal context graph (`ContextStore` / `ContextMaintenance`), durable task
//! state machine (`TaskStore`), 3-state CAS idempotency ledger (`IdempotencyStore`), and
//! BLAKE3 hash-chained audit ledger (`AuditLog`) so all backends enforce identical invariants
//! without duplicating business logic.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};

use gap_core::clock::Timestamp;
use gap_core::ids::TaskId;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use uuid::{Builder as UuidBuilder, Uuid};

use crate::audit::canonical::{
    GENESIS_HASH, compute_record_hash, validate_entry, verify_ordered_records,
};
use crate::audit::{AuditRecord, AuditVerifyReport};
use crate::error::StoreError;
use crate::idempotency::{
    IdempotencyOutcome, IdempotencyRecord, IdempotencyStatus, validate_idempotency_key,
};
use crate::tasks::{
    TaskEventRecord, TaskQueryFilter, TaskRecord, TaskStatus, TaskTransitionRequest,
};
use crate::types::{
    BatchResult, Caller, Direction, Edge, EdgeId, EdgeResolution, EdgeType, GraphCounts,
    MAX_BATCH_ITEMS, NewEdge, NewNode, Node, NodeId, NodeType, Provenance, PurgePolicy,
    PurgeReport, ResolvedScope, Scope, TraverseQuery, TraverseResult, TraverseResume,
    TraverseStats, TraverseStrategy, TraverseWarning, append_canonical_json, micros_to_timestamp,
    normalize_timestamp, timestamp_to_micros, validate_caller, validate_new_edge,
    validate_new_node, validate_search_limit, validate_traverse_query,
};

/// Stored bi-temporal node version inside the transactional state model.
#[derive(Debug, Clone)]
pub(crate) struct StoredNodeVersion {
    pub id: String,
    pub node_type: String,
    pub label: String,
    pub summary: Option<String>,
    pub props_json: String,
    pub scope: Scope,
    pub base_scope: Scope,
    pub owner_principal: String,
    pub task_id: Option<TaskId>,
    pub group_name: Option<String>,
    pub expires_at_us: Option<i64>,
    pub prov_source: String,
    pub prov_desc_hash: Option<String>,
    pub prov_confidence: Option<f32>,
    pub prov_extracted_at_us: Option<i64>,
    pub prov_agent: Option<String>,
    pub valid_from_us: i64,
    pub valid_to_us: Option<i64>,
    pub content_hash: [u8; 32],
}

/// Stored bi-temporal edge version inside the transactional state model.
#[derive(Debug, Clone)]
pub(crate) struct StoredEdgeVersion {
    pub id: String,
    pub edge_type: String,
    pub from_id: String,
    pub to_id: String,
    pub props_json: String,
    pub confidence: Option<f32>,
    pub resolution: EdgeResolution,
    pub prov_source: String,
    pub prov_desc_hash: Option<String>,
    pub prov_confidence: Option<f32>,
    pub prov_extracted_at_us: Option<i64>,
    pub prov_agent: Option<String>,
    pub valid_from_us: i64,
    pub valid_to_us: Option<i64>,
    pub content_hash: [u8; 32],
}

/// Per-tenant active counters (`tenant_stats` table).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TenantStats {
    pub active_nodes: u64,
    pub active_edges: u64,
}

/// Per-tenant task row matching `tasks` table.
#[derive(Debug, Clone)]
pub(crate) struct StoredTask {
    pub record: TaskRecord,
    pub last_seq: u64,
}

/// Per-tenant 3-state CAS idempotency entry with optional replica owner & stuck-lease deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredIdempotencyEntry {
    pub record: IdempotencyRecord,
    pub owner_replica: Option<String>,
    pub lease_expires_at: Option<Timestamp>,
    pub cas_version: u64,
}

/// Full tenant-partitioned state snapshot supporting atomic rollback across all 4 traits.
#[derive(Debug, Clone, Default)]
pub(crate) struct CoreState {
    pub nodes_by_tenant: BTreeMap<String, Vec<StoredNodeVersion>>,
    pub edges_by_tenant: BTreeMap<String, Vec<StoredEdgeVersion>>,
    pub stats_by_tenant: BTreeMap<String, TenantStats>,
    pub tasks_by_tenant: BTreeMap<String, HashMap<TaskId, StoredTask>>,
    pub task_events_by_tenant: BTreeMap<String, HashMap<TaskId, Vec<TaskEventRecord>>>,
    pub idempotency_by_tenant: BTreeMap<String, BTreeMap<String, StoredIdempotencyEntry>>,
    pub audit_chains: BTreeMap<String, Vec<AuditRecord>>,
}

/// Splits raw text or an untrusted search query into lowercase alphanumeric tokens, ensuring
/// hostile FTS punctuation (`"`, `*`, `NEAR(`, `OR`, `-`, `;`) is neutralized as literal tokens.
#[must_use]
pub(crate) fn tokenize_alphanumeric(raw: &str) -> Vec<String> {
    raw.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect()
}

pub(crate) fn mint_uuid_v7_with_seq(unix_ms: i64, seq: u64) -> Uuid {
    let ms = u64::try_from(unix_ms.max(0)).unwrap_or(0);
    let entropy = *Uuid::new_v4().as_bytes();
    let mut rand_bytes = [0u8; 10];
    let seq_hi = ((seq >> 8) as u8) & 0x0f;
    let seq_lo = (seq & 0xff) as u8;
    rand_bytes[0] = (entropy[0] & 0xf0) | seq_hi;
    rand_bytes[1] = seq_lo;
    rand_bytes[2..10].copy_from_slice(&entropy[2..10]);
    UuidBuilder::from_unix_timestamp_millis(ms, &rand_bytes).into_uuid()
}

fn scope_wire_str(scope: Scope) -> &'static str {
    match scope {
        Scope::Private => "PRIVATE",
        Scope::Task => "TASK",
        Scope::Group => "GROUP",
        Scope::Global => "GLOBAL",
        Scope::Ephemeral => "EPHEMERAL",
    }
}

fn is_base_scope_visible(
    base_scope: Scope,
    owner_principal: &str,
    task_id: Option<TaskId>,
    group_name: Option<&str>,
    caller: &Caller,
) -> bool {
    match base_scope {
        Scope::Global => true,
        Scope::Private => owner_principal == caller.principal,
        Scope::Group => group_name.is_some_and(|g| caller.groups.contains(g)),
        Scope::Task => task_id.is_some_and(|tid| caller.task_chain.contains(&tid)),
        Scope::Ephemeral => false,
    }
}

fn is_node_visible_at(
    node: &StoredNodeVersion,
    caller: &Caller,
    now_us: i64,
    as_of_us: i64,
) -> bool {
    let temporal_ok =
        node.valid_from_us <= as_of_us && node.valid_to_us.is_none_or(|vt| as_of_us < vt);
    if !temporal_ok {
        return false;
    }
    if node.scope == Scope::Ephemeral {
        let Some(exp) = node.expires_at_us else {
            return false;
        };
        if exp <= now_us || exp <= as_of_us {
            return false;
        }
    }
    is_base_scope_visible(
        node.base_scope,
        &node.owner_principal,
        node.task_id,
        node.group_name.as_deref(),
        caller,
    )
}

fn is_node_current_visible(node: &StoredNodeVersion, caller: &Caller, now_us: i64) -> bool {
    if node.valid_to_us.is_some() {
        return false;
    }
    if node.scope == Scope::Ephemeral && node.expires_at_us.is_none_or(|exp| exp <= now_us) {
        return false;
    }
    is_base_scope_visible(
        node.base_scope,
        &node.owner_principal,
        node.task_id,
        node.group_name.as_deref(),
        caller,
    )
}

fn node_content_hash(
    node: &NewNode,
    props_json: &str,
    resolved: &ResolvedScope,
) -> Result<[u8; 32], StoreError> {
    let extracted_us = node
        .provenance
        .extracted_at
        .map(normalize_timestamp)
        .transpose()?
        .map(timestamp_to_micros);
    let conf_bits = node.provenance.confidence.map(|c| {
        let norm = if c == 0.0 { 0.0 } else { c };
        norm.to_bits()
    });
    let payload = serde_json::json!([
        node.node_type.as_str(),
        &node.label,
        &node.summary,
        props_json,
        scope_wire_str(resolved.scope),
        scope_wire_str(resolved.base_scope),
        resolved.task_id.map(|t| t.to_string()),
        &resolved.group,
        resolved.expires_at_us,
        &node.provenance.source,
        &node.provenance.desc_hash,
        conf_bits,
        extracted_us,
        &node.provenance.agent,
    ]);
    let mut bytes = Vec::with_capacity(128);
    append_canonical_json(&payload, &mut bytes)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn edge_content_hash(
    edge: &NewEdge,
    props_json: &str,
    norm_conf: Option<f32>,
) -> Result<[u8; 32], StoreError> {
    let extracted_us = edge
        .provenance
        .extracted_at
        .map(normalize_timestamp)
        .transpose()?
        .map(timestamp_to_micros);
    let prov_conf_bits = edge.provenance.confidence.map(|c| {
        let norm = if c == 0.0 { 0.0 } else { c };
        norm.to_bits()
    });
    let res_tag = match edge.resolution {
        EdgeResolution::Exact => "EXACT",
        EdgeResolution::Heuristic => "HEURISTIC",
    };
    let payload = serde_json::json!([
        edge.edge_type.as_str(),
        edge.from.as_str(),
        edge.to.as_str(),
        props_json,
        norm_conf.map(f32::to_bits),
        res_tag,
        &edge.provenance.source,
        &edge.provenance.desc_hash,
        prov_conf_bits,
        extracted_us,
        &edge.provenance.agent,
    ]);
    let mut bytes = Vec::with_capacity(128);
    append_canonical_json(&payload, &mut bytes)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn materialize_node(v: &StoredNodeVersion) -> Result<Node, StoreError> {
    let props: JsonMap<String, JsonValue> =
        serde_json::from_str(&v.props_json).map_err(|_| StoreError::Corrupt)?;
    let expires_at = match v.expires_at_us {
        Some(us) => Some(micros_to_timestamp(us).map_err(|_| StoreError::Corrupt)?),
        None => None,
    };
    let extracted_at = match v.prov_extracted_at_us {
        Some(us) => Some(micros_to_timestamp(us).map_err(|_| StoreError::Corrupt)?),
        None => None,
    };
    let valid_from = micros_to_timestamp(v.valid_from_us).map_err(|_| StoreError::Corrupt)?;
    let valid_to = match v.valid_to_us {
        Some(us) => Some(micros_to_timestamp(us).map_err(|_| StoreError::Corrupt)?),
        None => None,
    };
    Ok(Node {
        id: NodeId::new(v.id.clone()).map_err(|_| StoreError::Corrupt)?,
        node_type: NodeType::new(v.node_type.clone()).map_err(|_| StoreError::Corrupt)?,
        label: v.label.clone(),
        summary: v.summary.clone(),
        props,
        scope: v.scope,
        owner_principal: v.owner_principal.clone(),
        task_id: v.task_id,
        group: v.group_name.clone(),
        expires_at,
        provenance: Provenance {
            source: v.prov_source.clone(),
            desc_hash: v.prov_desc_hash.clone(),
            confidence: v.prov_confidence,
            extracted_at,
            agent: v.prov_agent.clone(),
        },
        valid_from,
        valid_to,
    })
}

fn materialize_edge(v: &StoredEdgeVersion) -> Result<Edge, StoreError> {
    let props: JsonMap<String, JsonValue> =
        serde_json::from_str(&v.props_json).map_err(|_| StoreError::Corrupt)?;
    let extracted_at = match v.prov_extracted_at_us {
        Some(us) => Some(micros_to_timestamp(us).map_err(|_| StoreError::Corrupt)?),
        None => None,
    };
    let valid_from = micros_to_timestamp(v.valid_from_us).map_err(|_| StoreError::Corrupt)?;
    let valid_to = match v.valid_to_us {
        Some(us) => Some(micros_to_timestamp(us).map_err(|_| StoreError::Corrupt)?),
        None => None,
    };
    Ok(Edge {
        id: EdgeId::new(v.id.clone()).map_err(|_| StoreError::Corrupt)?,
        edge_type: EdgeType::new(v.edge_type.clone()).map_err(|_| StoreError::Corrupt)?,
        from: NodeId::new(v.from_id.clone()).map_err(|_| StoreError::Corrupt)?,
        to: NodeId::new(v.to_id.clone()).map_err(|_| StoreError::Corrupt)?,
        props,
        confidence: v.confidence,
        resolution: v.resolution,
        provenance: Provenance {
            source: v.prov_source.clone(),
            desc_hash: v.prov_desc_hash.clone(),
            confidence: v.prov_confidence,
            extracted_at,
            agent: v.prov_agent.clone(),
        },
        valid_from,
        valid_to,
    })
}

fn build_node_version(
    id: String,
    owner_principal: &str,
    raw: &NewNode,
    props_json: String,
    resolved: ResolvedScope,
    valid_from_us: i64,
    content_hash: [u8; 32],
) -> Result<StoredNodeVersion, StoreError> {
    let extracted_us = raw
        .provenance
        .extracted_at
        .map(normalize_timestamp)
        .transpose()?
        .map(timestamp_to_micros);
    Ok(StoredNodeVersion {
        id,
        node_type: raw.node_type.as_str().to_owned(),
        label: raw.label.clone(),
        summary: raw.summary.clone(),
        props_json,
        scope: resolved.scope,
        base_scope: resolved.base_scope,
        owner_principal: owner_principal.to_owned(),
        task_id: resolved.task_id,
        group_name: resolved.group,
        expires_at_us: resolved.expires_at_us,
        prov_source: raw.provenance.source.clone(),
        prov_desc_hash: raw.provenance.desc_hash.clone(),
        prov_confidence: raw.provenance.confidence,
        prov_extracted_at_us: extracted_us,
        prov_agent: raw.provenance.agent.clone(),
        valid_from_us,
        valid_to_us: None,
        content_hash,
    })
}

fn build_edge_version(
    id: String,
    raw: &NewEdge,
    props_json: String,
    norm_conf: Option<f32>,
    valid_from_us: i64,
    content_hash: [u8; 32],
) -> Result<StoredEdgeVersion, StoreError> {
    let extracted_us = raw
        .provenance
        .extracted_at
        .map(normalize_timestamp)
        .transpose()?
        .map(timestamp_to_micros);
    Ok(StoredEdgeVersion {
        id,
        edge_type: raw.edge_type.as_str().to_owned(),
        from_id: raw.from.as_str().to_owned(),
        to_id: raw.to.as_str().to_owned(),
        props_json,
        confidence: norm_conf,
        resolution: raw.resolution,
        prov_source: raw.provenance.source.clone(),
        prov_desc_hash: raw.provenance.desc_hash.clone(),
        prov_confidence: raw.provenance.confidence,
        prov_extracted_at_us: extracted_us,
        prov_agent: raw.provenance.agent.clone(),
        valid_from_us,
        valid_to_us: None,
        content_hash,
    })
}

fn find_current_node_idx(versions: &[StoredNodeVersion], id: &str) -> Option<usize> {
    versions
        .iter()
        .rposition(|v| v.id == id && v.valid_to_us.is_none())
}

fn find_node_as_of<'a>(
    versions: &'a [StoredNodeVersion],
    id: &str,
    as_of_us: i64,
) -> Option<&'a StoredNodeVersion> {
    versions.iter().rev().find(|v| {
        v.id == id && v.valid_from_us <= as_of_us && v.valid_to_us.is_none_or(|vt| as_of_us < vt)
    })
}

fn find_edge_as_of<'a>(
    versions: &'a [StoredEdgeVersion],
    id: &str,
    as_of_us: i64,
) -> Option<&'a StoredEdgeVersion> {
    versions.iter().rev().find(|v| {
        v.id == id && v.valid_from_us <= as_of_us && v.valid_to_us.is_none_or(|vt| as_of_us < vt)
    })
}

fn parse_edge_weight(edge: &Edge) -> Option<f64> {
    match edge.props.get("weight") {
        None => Some(1.0),
        Some(JsonValue::Number(num)) => {
            let w = num.as_f64()?;
            if w.is_finite() && w >= 0.0 {
                Some(if w == 0.0 { 0.0 } else { w })
            } else {
                None
            }
        }
        Some(_) => None,
    }
}

fn filter_visible_nodes_at<'a>(
    nodes: &'a [StoredNodeVersion],
    caller: &Caller,
    now_us: i64,
    as_of_us: i64,
    scopes_filter: Option<&[Scope]>,
) -> HashMap<&'a str, &'a StoredNodeVersion> {
    let mut visible = HashMap::new();
    for v in nodes {
        if is_node_visible_at(v, caller, now_us, as_of_us)
            && scopes_filter.is_none_or(|s| s.contains(&v.scope))
        {
            visible.insert(v.id.as_str(), v);
        }
    }
    visible
}

fn eligible_neighbours<'a>(
    edges: &'a [StoredEdgeVersion],
    visible_nodes: &HashMap<&'a str, &'a StoredNodeVersion>,
    origin_id: &str,
    direction: Direction,
    edge_types_filter: Option<&[EdgeType]>,
    as_of_us: i64,
) -> Result<Vec<(String, Edge)>, StoreError> {
    let mut out = Vec::new();
    for ev in edges {
        let temporal_ok =
            ev.valid_from_us <= as_of_us && ev.valid_to_us.is_none_or(|vt| as_of_us < vt);
        if !temporal_ok {
            continue;
        }
        if let Some(allowed) = edge_types_filter
            && !allowed.iter().any(|et| et.as_str() == ev.edge_type)
        {
            continue;
        }
        match direction {
            Direction::Outbound => {
                if ev.from_id == origin_id && visible_nodes.contains_key(ev.to_id.as_str()) {
                    out.push((ev.to_id.clone(), materialize_edge(ev)?));
                }
            }
            Direction::Inbound => {
                if ev.to_id == origin_id && visible_nodes.contains_key(ev.from_id.as_str()) {
                    out.push((ev.from_id.clone(), materialize_edge(ev)?));
                }
            }
            Direction::Both => {
                if ev.from_id == origin_id && visible_nodes.contains_key(ev.to_id.as_str()) {
                    out.push((ev.to_id.clone(), materialize_edge(ev)?));
                } else if ev.to_id == origin_id
                    && ev.from_id != origin_id
                    && visible_nodes.contains_key(ev.from_id.as_str())
                {
                    out.push((ev.from_id.clone(), materialize_edge(ev)?));
                }
            }
        }
    }
    out.sort_by(|(na, ea), (nb, eb)| na.cmp(nb).then_with(|| ea.id.cmp(&eb.id)));
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct OrdCost(f64);

impl Eq for OrdCost {}

impl PartialOrd for OrdCost {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrdCost {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// Executes an atomic rollback-protected closure against `state`.
pub(crate) fn with_rollback<F, T>(state: &mut CoreState, op: F) -> Result<T, StoreError>
where
    F: FnOnce(&mut CoreState) -> Result<T, StoreError>,
{
    let backup = state.clone();
    match op(state) {
        Ok(res) => Ok(res),
        Err(err) => {
            *state = backup;
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn put_batch_on_state<F>(
    state: &mut CoreState,
    tenant_str: &str,
    writer: &Caller,
    nodes: &[NewNode],
    edges: &[NewEdge],
    now_us: i64,
    max_nodes_per_tenant: u64,
    max_edges_per_tenant: u64,
    mut mint_uuid: F,
) -> Result<BatchResult, StoreError>
where
    F: FnMut() -> Uuid,
{
    validate_caller(writer)?;
    let total = nodes.len().saturating_add(edges.len());
    if total > MAX_BATCH_ITEMS {
        return Err(StoreError::Invalid {
            field: "batch",
            reason: "batch exceeds 1000 items",
        });
    }

    let mut prepared_nodes = Vec::with_capacity(nodes.len());
    for raw_node in nodes {
        let (props_json, resolved) = validate_new_node(raw_node, now_us)?;
        let hash = node_content_hash(raw_node, &props_json, &resolved)?;
        prepared_nodes.push((raw_node, props_json, resolved, hash));
    }

    let mut prepared_edges = Vec::with_capacity(edges.len());
    for raw_edge in edges {
        let (props_json, norm_conf) = validate_new_edge(raw_edge)?;
        let hash = edge_content_hash(raw_edge, &props_json, norm_conf)?;
        prepared_edges.push((raw_edge, props_json, norm_conf, hash));
    }

    if total == 0 {
        return Ok(BatchResult::default());
    }

    let tenant_key = tenant_str.to_owned();
    with_rollback(state, |st| {
        let mut stats = st
            .stats_by_tenant
            .get(&tenant_key)
            .copied()
            .unwrap_or_default();
        let mut node_versions = st.nodes_by_tenant.remove(&tenant_key).unwrap_or_default();
        let mut edge_versions = st.edges_by_tenant.remove(&tenant_key).unwrap_or_default();

        let mut node_ids = Vec::with_capacity(prepared_nodes.len());
        let mut edge_ids = Vec::with_capacity(prepared_edges.len());
        let mut visible_cache: HashMap<String, bool> = HashMap::new();

        for (raw_node, props_json, resolved, hash) in prepared_nodes {
            match (&raw_node.id, resolved.scope) {
                (None, _) => {
                    if stats.active_nodes >= max_nodes_per_tenant {
                        return Err(StoreError::QuotaExceeded);
                    }
                    let minted = NodeId::new(mint_uuid().to_string())?;
                    let post_vis = is_base_scope_visible(
                        resolved.base_scope,
                        &writer.principal,
                        resolved.task_id,
                        resolved.group.as_deref(),
                        writer,
                    );
                    let ver = build_node_version(
                        minted.as_str().to_owned(),
                        &writer.principal,
                        raw_node,
                        props_json,
                        resolved,
                        now_us,
                        hash,
                    )?;
                    node_versions.push(ver);
                    stats.active_nodes = stats.active_nodes.saturating_add(1);
                    visible_cache.insert(minted.as_str().to_owned(), post_vis);
                    node_ids.push(minted);
                }
                (Some(id), Scope::Global) => {
                    if let Some(idx) = find_current_node_idx(&node_versions, id.as_str()) {
                        let existing_vis =
                            is_node_current_visible(&node_versions[idx], writer, now_us);
                        if !existing_vis {
                            return Err(StoreError::Conflict);
                        }
                        if node_versions[idx].content_hash != hash {
                            let eff_now = now_us.max(node_versions[idx].valid_from_us);
                            node_versions[idx].valid_to_us = Some(eff_now);
                            let ver = build_node_version(
                                id.as_str().to_owned(),
                                &writer.principal,
                                raw_node,
                                props_json,
                                resolved,
                                eff_now,
                                hash,
                            )?;
                            node_versions.push(ver);
                        }
                        visible_cache.insert(id.as_str().to_owned(), true);
                        node_ids.push(id.clone());
                    } else {
                        if stats.active_nodes >= max_nodes_per_tenant {
                            return Err(StoreError::QuotaExceeded);
                        }
                        let ver = build_node_version(
                            id.as_str().to_owned(),
                            &writer.principal,
                            raw_node,
                            props_json,
                            resolved,
                            now_us,
                            hash,
                        )?;
                        node_versions.push(ver);
                        stats.active_nodes = stats.active_nodes.saturating_add(1);
                        visible_cache.insert(id.as_str().to_owned(), true);
                        node_ids.push(id.clone());
                    }
                }
                (Some(id), _) => {
                    let Some(idx) = find_current_node_idx(&node_versions, id.as_str()) else {
                        return Err(StoreError::NotFound);
                    };
                    if !is_node_current_visible(&node_versions[idx], writer, now_us) {
                        return Err(StoreError::NotFound);
                    }
                    if node_versions[idx].scope == Scope::Global {
                        return Err(StoreError::Invalid {
                            field: "scope",
                            reason: "cannot change a GLOBAL node to a non-GLOBAL scope",
                        });
                    }
                    let owner_changed = node_versions[idx].owner_principal != writer.principal;
                    let post_vis = is_base_scope_visible(
                        resolved.base_scope,
                        &writer.principal,
                        resolved.task_id,
                        resolved.group.as_deref(),
                        writer,
                    );
                    if node_versions[idx].content_hash != hash || owner_changed {
                        let eff_now = now_us.max(node_versions[idx].valid_from_us);
                        node_versions[idx].valid_to_us = Some(eff_now);
                        let ver = build_node_version(
                            id.as_str().to_owned(),
                            &writer.principal,
                            raw_node,
                            props_json,
                            resolved,
                            eff_now,
                            hash,
                        )?;
                        node_versions.push(ver);
                    }
                    visible_cache.insert(id.as_str().to_owned(), post_vis);
                    node_ids.push(id.clone());
                }
            }
        }

        for (raw_edge, props_json, norm_conf, hash) in prepared_edges {
            for endpoint_id in [raw_edge.from.as_str(), raw_edge.to.as_str()] {
                let vis = if let Some(&cached) = visible_cache.get(endpoint_id) {
                    cached
                } else {
                    let computed =
                        find_current_node_idx(&node_versions, endpoint_id).is_some_and(|i| {
                            is_node_current_visible(&node_versions[i], writer, now_us)
                        });
                    visible_cache.insert(endpoint_id.to_owned(), computed);
                    computed
                };
                if !vis {
                    return Err(StoreError::NotFound);
                }
            }

            let existing_edge_idx = edge_versions.iter().rposition(|ev| {
                ev.valid_to_us.is_none()
                    && ev.edge_type == raw_edge.edge_type.as_str()
                    && ev.from_id == raw_edge.from.as_str()
                    && ev.to_id == raw_edge.to.as_str()
            });

            if let Some(e_idx) = existing_edge_idx {
                let existing_id = EdgeId::new(edge_versions[e_idx].id.clone())?;
                if let Some(given_id) = &raw_edge.id
                    && given_id != &existing_id
                {
                    return Err(StoreError::Conflict);
                }
                if edge_versions[e_idx].content_hash != hash {
                    let eff_now = now_us.max(edge_versions[e_idx].valid_from_us);
                    edge_versions[e_idx].valid_to_us = Some(eff_now);
                    let ver = build_edge_version(
                        existing_id.as_str().to_owned(),
                        raw_edge,
                        props_json,
                        norm_conf,
                        eff_now,
                        hash,
                    )?;
                    edge_versions.push(ver);
                }
                edge_ids.push(existing_id);
            } else {
                if stats.active_edges >= max_edges_per_tenant {
                    return Err(StoreError::QuotaExceeded);
                }
                let edge_id = match &raw_edge.id {
                    Some(id) => id.clone(),
                    None => EdgeId::new(mint_uuid().to_string())?,
                };
                let ver = build_edge_version(
                    edge_id.as_str().to_owned(),
                    raw_edge,
                    props_json,
                    norm_conf,
                    now_us,
                    hash,
                )?;
                edge_versions.push(ver);
                stats.active_edges = stats.active_edges.saturating_add(1);
                edge_ids.push(edge_id);
            }
        }

        st.stats_by_tenant.insert(tenant_key.clone(), stats);
        st.nodes_by_tenant.insert(tenant_key.clone(), node_versions);
        st.edges_by_tenant.insert(tenant_key, edge_versions);
        Ok(BatchResult { node_ids, edge_ids })
    })
}

pub(crate) fn get_node_on_state(
    state: &CoreState,
    tenant_str: &str,
    caller: &Caller,
    id: &NodeId,
    now_us: i64,
    as_of_us: i64,
) -> Result<Option<Node>, StoreError> {
    validate_caller(caller)?;
    let Some(versions) = state.nodes_by_tenant.get(tenant_str) else {
        return Ok(None);
    };
    let Some(ver) = find_node_as_of(versions, id.as_str(), as_of_us) else {
        return Ok(None);
    };
    if !is_node_visible_at(ver, caller, now_us, as_of_us) {
        return Ok(None);
    }
    materialize_node(ver).map(Some)
}

pub(crate) fn get_edge_on_state(
    state: &CoreState,
    tenant_str: &str,
    caller: &Caller,
    id: &EdgeId,
    now_us: i64,
    as_of_us: i64,
) -> Result<Option<Edge>, StoreError> {
    validate_caller(caller)?;
    let (Some(edge_versions), Some(node_versions)) = (
        state.edges_by_tenant.get(tenant_str),
        state.nodes_by_tenant.get(tenant_str),
    ) else {
        return Ok(None);
    };
    let Some(edge) = find_edge_as_of(edge_versions, id.as_str(), as_of_us) else {
        return Ok(None);
    };
    for ep in [&edge.from_id, &edge.to_id] {
        let Some(ep_node) = find_node_as_of(node_versions, ep, as_of_us) else {
            return Ok(None);
        };
        if !is_node_visible_at(ep_node, caller, now_us, as_of_us) {
            return Ok(None);
        }
    }
    materialize_edge(edge).map(Some)
}

pub(crate) fn tombstone_node_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    writer: &Caller,
    id: &NodeId,
    now_us: i64,
) -> Result<(), StoreError> {
    validate_caller(writer)?;
    with_rollback(state, |st| {
        let Some(node_versions) = st.nodes_by_tenant.get_mut(tenant_str) else {
            return Err(StoreError::NotFound);
        };
        let Some(idx) = find_current_node_idx(node_versions, id.as_str()) else {
            return Err(StoreError::NotFound);
        };
        if !is_node_current_visible(&node_versions[idx], writer, now_us) {
            return Err(StoreError::NotFound);
        }
        let eff_now = now_us.max(node_versions[idx].valid_from_us);
        node_versions[idx].valid_to_us = Some(eff_now);

        let mut closed_edges: u64 = 0;
        if let Some(edge_versions) = st.edges_by_tenant.get_mut(tenant_str) {
            for ev in edge_versions.iter_mut() {
                if ev.valid_to_us.is_none()
                    && (ev.from_id == id.as_str() || ev.to_id == id.as_str())
                {
                    ev.valid_to_us = Some(eff_now.max(ev.valid_from_us));
                    closed_edges = closed_edges.saturating_add(1);
                }
            }
        }
        let stats = st.stats_by_tenant.entry(tenant_str.to_owned()).or_default();
        stats.active_nodes = stats.active_nodes.saturating_sub(1);
        stats.active_edges = stats.active_edges.saturating_sub(closed_edges);
        Ok(())
    })
}

pub(crate) fn delete_node_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    writer: &Caller,
    id: &NodeId,
    now_us: i64,
) -> Result<(), StoreError> {
    validate_caller(writer)?;
    with_rollback(state, |st| {
        let Some(node_versions) = st.nodes_by_tenant.get_mut(tenant_str) else {
            return Err(StoreError::NotFound);
        };
        let has_visible = node_versions
            .iter()
            .any(|v| v.id == id.as_str() && is_node_visible_at(v, writer, now_us, now_us));
        let has_any = node_versions.iter().any(|v| v.id == id.as_str());
        if !has_any
            || (!has_visible
                && find_current_node_idx(node_versions, id.as_str())
                    .is_none_or(|i| !is_node_current_visible(&node_versions[i], writer, now_us)))
        {
            let owner_or_visible = node_versions.iter().any(|v| {
                v.id == id.as_str()
                    && is_base_scope_visible(
                        v.base_scope,
                        &v.owner_principal,
                        v.task_id,
                        v.group_name.as_deref(),
                        writer,
                    )
            });
            if !owner_or_visible {
                return Err(StoreError::NotFound);
            }
        }

        let mut active_node_delta: u64 = 0;
        node_versions.retain(|v| {
            if v.id == id.as_str() {
                if v.valid_to_us.is_none() {
                    active_node_delta = active_node_delta.saturating_add(1);
                }
                false
            } else {
                true
            }
        });

        let mut active_edge_delta: u64 = 0;
        if let Some(edge_versions) = st.edges_by_tenant.get_mut(tenant_str) {
            edge_versions.retain(|ev| {
                if ev.from_id == id.as_str() || ev.to_id == id.as_str() {
                    if ev.valid_to_us.is_none() {
                        active_edge_delta = active_edge_delta.saturating_add(1);
                    }
                    false
                } else {
                    true
                }
            });
        }

        let stats = st.stats_by_tenant.entry(tenant_str.to_owned()).or_default();
        stats.active_nodes = stats.active_nodes.saturating_sub(active_node_delta);
        stats.active_edges = stats.active_edges.saturating_sub(active_edge_delta);
        Ok(())
    })
}

pub(crate) fn traverse_on_state(
    state: &CoreState,
    tenant_str: &str,
    caller: &Caller,
    query: &TraverseQuery,
    now_us: i64,
) -> Result<TraverseResult, StoreError> {
    validate_caller(caller)?;
    let visited_cap = validate_traverse_query(query)?;
    let as_of_ts = match query.as_of {
        Some(ts) => normalize_timestamp(ts)?,
        None => micros_to_timestamp(now_us)?,
    };
    let as_of_us = timestamp_to_micros(as_of_ts);

    let node_versions = state
        .nodes_by_tenant
        .get(tenant_str)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let edge_versions = state
        .edges_by_tenant
        .get(tenant_str)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let visible_nodes = filter_visible_nodes_at(
        node_versions,
        caller,
        now_us,
        as_of_us,
        query.scopes.as_deref(),
    );
    if !visible_nodes.contains_key(query.from.as_str()) {
        return Ok(TraverseResult {
            nodes: Vec::new(),
            edges: Vec::new(),
            resume: None,
            truncated: false,
            stats: TraverseStats::default(),
            warnings: Vec::new(),
            as_of: as_of_ts,
        });
    }

    let cap_usize = visited_cap as usize;
    let scopes_slice = query.edge_types.as_deref();

    match query.strategy {
        TraverseStrategy::Bfs | TraverseStrategy::Shortest => {
            let mut dist: HashMap<String, u32> = HashMap::new();
            let mut parent_edge: HashMap<String, (String, Edge)> = HashMap::new();
            let mut ordered_nodes: Vec<(String, u32)> = Vec::new();
            let mut current_layer: BTreeSet<String> = BTreeSet::new();
            let mut truncated = false;
            let mut cutoff_depth = query.max_depth;

            dist.insert(query.from.as_str().to_owned(), 0);
            current_layer.insert(query.from.as_str().to_owned());
            ordered_nodes.push((query.from.as_str().to_owned(), 0));

            if ordered_nodes.len() > cap_usize {
                truncated = true;
                cutoff_depth = 0;
                ordered_nodes.truncate(cap_usize);
            }

            for depth in 0..query.max_depth {
                if truncated || current_layer.is_empty() {
                    break;
                }
                let mut next_layer: BTreeSet<String> = BTreeSet::new();
                for u in &current_layer {
                    let steps = eligible_neighbours(
                        edge_versions,
                        &visible_nodes,
                        u,
                        query.direction,
                        scopes_slice,
                        as_of_us,
                    )?;
                    for (v, edge) in steps {
                        let next_d = depth + 1;
                        if !dist.contains_key(&v) {
                            dist.insert(v.clone(), next_d);
                            parent_edge.insert(v.clone(), (u.clone(), edge));
                            next_layer.insert(v);
                        } else if dist.get(&v).copied() == Some(next_d) {
                            let replace = match parent_edge.get(&v) {
                                Some((cur_u, cur_e)) => (u, &edge.id) < (cur_u, &cur_e.id),
                                None => false,
                            };
                            if replace {
                                parent_edge.insert(v, (u.clone(), edge));
                            }
                        }
                    }
                }
                for v in &next_layer {
                    if ordered_nodes.len() >= cap_usize {
                        truncated = true;
                        cutoff_depth = depth + 1;
                        break;
                    }
                    ordered_nodes.push((v.clone(), depth + 1));
                }
                current_layer = next_layer;
            }

            let visited_count = u32::try_from(ordered_nodes.len()).unwrap_or(u32::MAX);
            let depth_reached = ordered_nodes.iter().map(|(_, d)| *d).max().unwrap_or(0);
            let start_idx = match &query.after {
                None => 0,
                Some(
                    TraverseResume::Bfs { depth, node_id }
                    | TraverseResume::Shortest { depth, node_id },
                ) => ordered_nodes
                    .partition_point(|(id, d)| (*d, id.as_str()) <= (*depth, node_id.as_str())),
                Some(_) => return Err(StoreError::Backend),
            };

            let remaining = &ordered_nodes[start_idx..];
            let take_n = remaining.len().min(query.first as usize);
            let page_slice = &remaining[..take_n];

            let resume = if remaining.len() > take_n {
                page_slice
                    .last()
                    .map(|(last_id, last_depth)| {
                        let nid = NodeId::new(last_id.clone())?;
                        Ok(match query.strategy {
                            TraverseStrategy::Bfs => TraverseResume::Bfs {
                                depth: *last_depth,
                                node_id: nid,
                            },
                            _ => TraverseResume::Shortest {
                                depth: *last_depth,
                                node_id: nid,
                            },
                        })
                    })
                    .transpose()?
            } else {
                None
            };

            let mut nodes = Vec::with_capacity(page_slice.len());
            let mut returned_depth: HashMap<&str, u32> = HashMap::new();
            for (id, d) in page_slice {
                let v = visible_nodes.get(id.as_str()).ok_or(StoreError::Backend)?;
                nodes.push(materialize_node(v)?);
                returned_depth.insert(id.as_str(), *d);
            }

            let mut edge_map: HashMap<EdgeId, Edge> = HashMap::new();
            match query.strategy {
                TraverseStrategy::Bfs => {
                    for (u_id, u_depth) in page_slice {
                        let expanded =
                            *u_depth < query.max_depth && (!truncated || *u_depth < cutoff_depth);
                        if !expanded {
                            continue;
                        }
                        for (v_id, edge) in eligible_neighbours(
                            edge_versions,
                            &visible_nodes,
                            u_id,
                            query.direction,
                            scopes_slice,
                            as_of_us,
                        )? {
                            if returned_depth.contains_key(v_id.as_str()) {
                                edge_map.insert(edge.id.clone(), edge);
                            }
                        }
                    }
                }
                TraverseStrategy::Shortest => {
                    for (v_id, _) in page_slice {
                        if let Some((p_id, edge)) = parent_edge.get(v_id)
                            && returned_depth.contains_key(p_id.as_str())
                        {
                            edge_map.insert(edge.id.clone(), edge.clone());
                        }
                    }
                }
                _ => {}
            }

            let mut edges: Vec<Edge> = edge_map.into_values().collect();
            edges.sort_by(|a, b| {
                let da = returned_depth.get(a.from.as_str()).copied().unwrap_or(0);
                let db = returned_depth.get(b.from.as_str()).copied().unwrap_or(0);
                da.cmp(&db).then_with(|| a.id.cmp(&b.id))
            });

            Ok(TraverseResult {
                stats: TraverseStats {
                    visited: visited_count,
                    returned: u32::try_from(nodes.len()).unwrap_or(u32::MAX),
                    depth_reached,
                },
                nodes,
                edges,
                resume,
                truncated,
                warnings: Vec::new(),
                as_of: as_of_ts,
            })
        }
        TraverseStrategy::Dfs => {
            let mut stack: Vec<(String, u32)> = vec![(query.from.as_str().to_owned(), 0)];
            let mut seen_order: Vec<(String, u32, u32)> = Vec::new();
            let mut visited_set: HashSet<String> = HashSet::new();
            let mut truncated = false;

            while let Some((u_id, depth)) = stack.pop() {
                if !visited_set.insert(u_id.clone()) {
                    continue;
                }
                if seen_order.len() >= cap_usize {
                    visited_set.remove(&u_id);
                    truncated = true;
                    break;
                }
                let ordinal = u32::try_from(seen_order.len()).unwrap_or(u32::MAX);
                seen_order.push((u_id.clone(), depth, ordinal));

                if depth < query.max_depth {
                    let neighbours = eligible_neighbours(
                        edge_versions,
                        &visible_nodes,
                        &u_id,
                        query.direction,
                        scopes_slice,
                        as_of_us,
                    )?;
                    for (v_id, _) in neighbours.into_iter().rev() {
                        if !visited_set.contains(&v_id) {
                            stack.push((v_id, depth + 1));
                        }
                    }
                }
            }

            let visited_count = u32::try_from(seen_order.len()).unwrap_or(u32::MAX);
            let depth_reached = seen_order.iter().map(|(_, d, _)| *d).max().unwrap_or(0);
            let start_idx = match &query.after {
                None => 0,
                Some(TraverseResume::Dfs { ordinal, node_id }) => {
                    seen_order.partition_point(|(id, _, ord)| {
                        (*ord, id.as_str()) <= (*ordinal, node_id.as_str())
                    })
                }
                Some(_) => return Err(StoreError::Backend),
            };

            let remaining = &seen_order[start_idx..];
            let take_n = remaining.len().min(query.first as usize);
            let page_slice = &remaining[..take_n];

            let resume = if remaining.len() > take_n {
                page_slice
                    .last()
                    .map(|(last_id, _, ord)| {
                        Ok(TraverseResume::Dfs {
                            ordinal: *ord,
                            node_id: NodeId::new(last_id.clone())?,
                        })
                    })
                    .transpose()?
            } else {
                None
            };

            let mut nodes = Vec::with_capacity(page_slice.len());
            let mut returned_depth: HashMap<&str, u32> = HashMap::new();
            for (id, d, _) in page_slice {
                let v = visible_nodes.get(id.as_str()).ok_or(StoreError::Backend)?;
                nodes.push(materialize_node(v)?);
                returned_depth.insert(id.as_str(), *d);
            }

            let mut edge_map: HashMap<EdgeId, Edge> = HashMap::new();
            for (u_id, u_depth, _) in page_slice {
                if *u_depth >= query.max_depth {
                    continue;
                }
                for (v_id, edge) in eligible_neighbours(
                    edge_versions,
                    &visible_nodes,
                    u_id,
                    query.direction,
                    scopes_slice,
                    as_of_us,
                )? {
                    if returned_depth.contains_key(v_id.as_str()) {
                        edge_map.insert(edge.id.clone(), edge);
                    }
                }
            }
            let mut edges: Vec<Edge> = edge_map.into_values().collect();
            edges.sort_by(|a, b| {
                let da = returned_depth.get(a.from.as_str()).copied().unwrap_or(0);
                let db = returned_depth.get(b.from.as_str()).copied().unwrap_or(0);
                da.cmp(&db).then_with(|| a.id.cmp(&b.id))
            });

            Ok(TraverseResult {
                stats: TraverseStats {
                    visited: visited_count,
                    returned: u32::try_from(nodes.len()).unwrap_or(u32::MAX),
                    depth_reached,
                },
                nodes,
                edges,
                resume,
                truncated,
                warnings: Vec::new(),
                as_of: as_of_ts,
            })
        }
        TraverseStrategy::Weighted => {
            let mut heap: BinaryHeap<Reverse<(OrdCost, String, u32)>> = BinaryHeap::new();
            let mut best_cost: HashMap<String, f64> = HashMap::new();
            let mut settled: Vec<(String, f64, u32)> = Vec::new();
            let mut settled_set: HashSet<String> = HashSet::new();
            let mut skipped_invalid_edges: HashSet<EdgeId> = HashSet::new();
            let mut truncated = false;

            best_cost.insert(query.from.as_str().to_owned(), 0.0);
            heap.push(Reverse((OrdCost(0.0), query.from.as_str().to_owned(), 0)));

            while let Some(Reverse((OrdCost(cost), u_id, depth))) = heap.pop() {
                if settled_set.contains(&u_id) {
                    continue;
                }
                if settled.len() >= cap_usize {
                    truncated = true;
                    break;
                }
                settled_set.insert(u_id.clone());
                settled.push((u_id.clone(), cost, depth));

                if depth < query.max_depth {
                    for (v_id, edge) in eligible_neighbours(
                        edge_versions,
                        &visible_nodes,
                        &u_id,
                        query.direction,
                        scopes_slice,
                        as_of_us,
                    )? {
                        let Some(w) = parse_edge_weight(&edge) else {
                            skipped_invalid_edges.insert(edge.id);
                            continue;
                        };
                        let next_cost = cost + w;
                        if !next_cost.is_finite() {
                            continue;
                        }
                        let improve = best_cost.get(&v_id).is_none_or(|&prev| next_cost < prev);
                        if improve {
                            best_cost.insert(v_id.clone(), next_cost);
                            heap.push(Reverse((OrdCost(next_cost), v_id, depth + 1)));
                        }
                    }
                }
            }

            let visited_count = u32::try_from(settled.len()).unwrap_or(u32::MAX);
            let depth_reached = settled.iter().map(|(_, _, d)| *d).max().unwrap_or(0);
            let start_idx = match &query.after {
                None => 0,
                Some(TraverseResume::Weighted { cost_bits, node_id }) => {
                    let cursor_cost = f64::from_bits(*cost_bits);
                    settled.partition_point(|(id, c, _)| {
                        c.total_cmp(&cursor_cost)
                            .then_with(|| id.as_str().cmp(node_id.as_str()))
                            != std::cmp::Ordering::Greater
                    })
                }
                Some(_) => return Err(StoreError::Backend),
            };

            let remaining = &settled[start_idx..];
            let take_n = remaining.len().min(query.first as usize);
            let page_slice = &remaining[..take_n];
            let resume = if remaining.len() > take_n {
                page_slice
                    .last()
                    .map(|(last_id, last_cost, _)| {
                        let norm = if *last_cost == 0.0 { 0.0 } else { *last_cost };
                        Ok(TraverseResume::Weighted {
                            cost_bits: norm.to_bits(),
                            node_id: NodeId::new(last_id.clone())?,
                        })
                    })
                    .transpose()?
            } else {
                None
            };

            let mut nodes = Vec::with_capacity(page_slice.len());
            let mut returned_depth: HashMap<&str, u32> = HashMap::new();
            for (id, _, d) in page_slice {
                let v = visible_nodes.get(id.as_str()).ok_or(StoreError::Backend)?;
                nodes.push(materialize_node(v)?);
                returned_depth.insert(id.as_str(), *d);
            }

            let mut edge_map: HashMap<EdgeId, Edge> = HashMap::new();
            for (u_id, _, u_depth) in page_slice {
                if *u_depth >= query.max_depth {
                    continue;
                }
                for (v_id, edge) in eligible_neighbours(
                    edge_versions,
                    &visible_nodes,
                    u_id,
                    query.direction,
                    scopes_slice,
                    as_of_us,
                )? {
                    if parse_edge_weight(&edge).is_some()
                        && returned_depth.contains_key(v_id.as_str())
                    {
                        edge_map.insert(edge.id.clone(), edge);
                    }
                }
            }
            let mut edges: Vec<Edge> = edge_map.into_values().collect();
            edges.sort_by(|a, b| {
                let da = returned_depth.get(a.from.as_str()).copied().unwrap_or(0);
                let db = returned_depth.get(b.from.as_str()).copied().unwrap_or(0);
                da.cmp(&db).then_with(|| a.id.cmp(&b.id))
            });

            let mut warnings = Vec::new();
            if !skipped_invalid_edges.is_empty() {
                warnings.push(TraverseWarning::SkippedInvalidWeights {
                    count: u32::try_from(skipped_invalid_edges.len()).unwrap_or(u32::MAX),
                });
            }

            Ok(TraverseResult {
                stats: TraverseStats {
                    visited: visited_count,
                    returned: u32::try_from(nodes.len()).unwrap_or(u32::MAX),
                    depth_reached,
                },
                nodes,
                edges,
                resume,
                truncated,
                warnings,
                as_of: as_of_ts,
            })
        }
    }
}

pub(crate) fn search_nodes_on_state(
    state: &CoreState,
    tenant_str: &str,
    caller: &Caller,
    query: &str,
    limit: u32,
    now_us: i64,
    as_of_us: i64,
) -> Result<Vec<Node>, StoreError> {
    validate_caller(caller)?;
    validate_search_limit(limit)?;
    let query_tokens = tokenize_alphanumeric(query);
    if query_tokens.is_empty() {
        return Ok(Vec::new());
    }

    let Some(node_versions) = state.nodes_by_tenant.get(tenant_str) else {
        return Ok(Vec::new());
    };
    let visible = filter_visible_nodes_at(node_versions, caller, now_us, as_of_us, None);

    let mut scored: Vec<(f64, &str, &StoredNodeVersion)> = Vec::new();
    for (id, ver) in visible {
        let mut label_counts: BTreeMap<String, usize> = BTreeMap::new();
        for tok in tokenize_alphanumeric(&ver.label) {
            *label_counts.entry(tok).or_insert(0) += 1;
        }
        let mut summary_counts: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(ref sum) = ver.summary {
            for tok in tokenize_alphanumeric(sum) {
                *summary_counts.entry(tok).or_insert(0) += 1;
            }
        }

        let mut all_present = true;
        let mut score = 0.0f64;
        for qtok in &query_tokens {
            let lc = label_counts.get(qtok).copied().unwrap_or(0);
            let sc = summary_counts.get(qtok).copied().unwrap_or(0);
            if lc == 0 && sc == 0 {
                all_present = false;
                break;
            }
            let tf = (lc as f64) * 2.0 + (sc as f64);
            score += tf / (tf + 1.2);
        }
        if all_present {
            scored.push((score, id, ver));
        }
    }

    scored.sort_by(|(sa, ida, _), (sb, idb, _)| sb.total_cmp(sa).then_with(|| ida.cmp(idb)));
    scored.truncate(limit as usize);

    let mut results = Vec::with_capacity(scored.len());
    for (_, _, ver) in scored {
        results.push(materialize_node(ver)?);
    }
    Ok(results)
}

pub(crate) fn counts_on_state(
    state: &CoreState,
    tenant_str: &str,
    caller: &Caller,
    now_us: i64,
    as_of_us: i64,
) -> Result<GraphCounts, StoreError> {
    validate_caller(caller)?;
    let node_versions = state
        .nodes_by_tenant
        .get(tenant_str)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let edge_versions = state
        .edges_by_tenant
        .get(tenant_str)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let visible = filter_visible_nodes_at(node_versions, caller, now_us, as_of_us, None);
    let mut edge_count: u64 = 0;
    for ev in edge_versions {
        let temporal_ok =
            ev.valid_from_us <= as_of_us && ev.valid_to_us.is_none_or(|vt| as_of_us < vt);
        if temporal_ok
            && visible.contains_key(ev.from_id.as_str())
            && visible.contains_key(ev.to_id.as_str())
        {
            edge_count = edge_count.saturating_add(1);
        }
    }
    Ok(GraphCounts {
        nodes: u64::try_from(visible.len()).unwrap_or(u64::MAX),
        edges: edge_count,
    })
}

pub(crate) fn tombstone_task_nodes_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    task_id: TaskId,
    now_us: i64,
) -> Result<u64, StoreError> {
    with_rollback(state, |st| {
        let Some(node_versions) = st.nodes_by_tenant.get_mut(tenant_str) else {
            return Ok(0);
        };
        let mut closed_ids: HashSet<String> = HashSet::new();
        let mut closed_count: u64 = 0;
        for v in node_versions.iter_mut() {
            if v.base_scope == Scope::Task && v.task_id == Some(task_id) && v.valid_to_us.is_none()
            {
                v.valid_to_us = Some(now_us.max(v.valid_from_us));
                closed_ids.insert(v.id.clone());
                closed_count = closed_count.saturating_add(1);
            }
        }
        let mut closed_edges: u64 = 0;
        if !closed_ids.is_empty()
            && let Some(edge_versions) = st.edges_by_tenant.get_mut(tenant_str)
        {
            for ev in edge_versions.iter_mut() {
                if ev.valid_to_us.is_none()
                    && (closed_ids.contains(&ev.from_id) || closed_ids.contains(&ev.to_id))
                {
                    ev.valid_to_us = Some(now_us.max(ev.valid_from_us));
                    closed_edges = closed_edges.saturating_add(1);
                }
            }
        }
        let stats = st.stats_by_tenant.entry(tenant_str.to_owned()).or_default();
        stats.active_nodes = stats.active_nodes.saturating_sub(closed_count);
        stats.active_edges = stats.active_edges.saturating_sub(closed_edges);
        Ok(closed_count)
    })
}

pub(crate) fn purge_expired_on_state(
    state: &mut CoreState,
    policy: &PurgePolicy,
    now_us: i64,
) -> Result<PurgeReport, StoreError> {
    let retention_us = i64::try_from(policy.task_retention.as_micros()).unwrap_or(i64::MAX);
    let cutoff_us = now_us.saturating_sub(retention_us);

    with_rollback(state, |st| {
        let mut report = PurgeReport::default();
        let tenants: Vec<String> = st.nodes_by_tenant.keys().cloned().collect();

        for tenant_str in tenants {
            let Some(mut node_versions) = st.nodes_by_tenant.remove(&tenant_str) else {
                continue;
            };
            let mut edge_versions = st.edges_by_tenant.remove(&tenant_str).unwrap_or_default();

            let mut removed_ephemeral_ids: HashSet<String> = HashSet::new();
            let mut active_ephem_delta: u64 = 0;
            node_versions.retain(|v| {
                let expired =
                    v.scope == Scope::Ephemeral && v.expires_at_us.is_some_and(|exp| exp <= now_us);
                if expired {
                    report.purged_ephemeral_nodes = report.purged_ephemeral_nodes.saturating_add(1);
                    removed_ephemeral_ids.insert(v.id.clone());
                    if v.valid_to_us.is_none() {
                        active_ephem_delta = active_ephem_delta.saturating_add(1);
                    }
                    false
                } else {
                    true
                }
            });

            let surviving_ids: HashSet<String> = node_versions
                .iter()
                .filter(|v| {
                    v.valid_to_us.is_none() || v.valid_to_us.is_some_and(|vt| vt > cutoff_us)
                })
                .map(|v| v.id.clone())
                .collect();

            let mut removed_task_ids: HashSet<String> = HashSet::new();
            node_versions.retain(|v| {
                let purge_task = v.scope == Scope::Task
                    && v.valid_to_us.is_some_and(|vt| vt <= cutoff_us)
                    && !surviving_ids.contains(&v.id);
                if purge_task {
                    report.purged_task_nodes = report.purged_task_nodes.saturating_add(1);
                    removed_task_ids.insert(v.id.clone());
                    false
                } else {
                    true
                }
            });

            let remaining_ids: HashSet<String> =
                node_versions.iter().map(|v| v.id.clone()).collect();
            let mut active_edge_delta: u64 = 0;
            edge_versions.retain(|ev| {
                let orphaned =
                    !remaining_ids.contains(&ev.from_id) || !remaining_ids.contains(&ev.to_id);
                if orphaned
                    && (removed_ephemeral_ids.contains(&ev.from_id)
                        || removed_ephemeral_ids.contains(&ev.to_id)
                        || removed_task_ids.contains(&ev.from_id)
                        || removed_task_ids.contains(&ev.to_id))
                {
                    report.purged_edges = report.purged_edges.saturating_add(1);
                    if ev.valid_to_us.is_none() {
                        active_edge_delta = active_edge_delta.saturating_add(1);
                    }
                    false
                } else {
                    true
                }
            });

            let stats = st
                .stats_by_tenant
                .entry(tenant_str.clone())
                .or_insert_with(TenantStats::default);
            stats.active_nodes = stats.active_nodes.saturating_sub(active_ephem_delta);
            stats.active_edges = stats.active_edges.saturating_sub(active_edge_delta);

            st.nodes_by_tenant.insert(tenant_str.clone(), node_versions);
            st.edges_by_tenant.insert(tenant_str, edge_versions);
        }
        Ok(report)
    })
}

// ---------------------------------------------------------------------------
// TaskStore operations on CoreState
// ---------------------------------------------------------------------------

pub(crate) fn put_task_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    record: &TaskRecord,
    event: &TaskEventRecord,
) -> Result<(), StoreError> {
    if event.task_id != record.task_id {
        return Err(StoreError::Invalid {
            field: "task_id",
            reason: "event task_id must match record task_id",
        });
    }
    if event.status != record.status {
        return Err(StoreError::Invalid {
            field: "status",
            reason: "event status must match record status",
        });
    }
    let _ = i64::try_from(event.seq).map_err(|_| StoreError::Invalid {
        field: "seq",
        reason: "sequence number exceeds i64 range",
    })?;

    let tenant_key = tenant_str.to_owned();
    let tasks = state.tasks_by_tenant.entry(tenant_key.clone()).or_default();

    if let Some(existing) = tasks.get_mut(&record.task_id) {
        if !existing.record.status.can_transition_to(record.status) {
            return Err(StoreError::Conflict);
        }
        let expected_seq = existing
            .last_seq
            .checked_add(1)
            .ok_or(StoreError::Conflict)?;
        if event.seq != expected_seq {
            return Err(StoreError::Conflict);
        }
        existing.record = record.clone();
        existing.last_seq = event.seq;
    } else {
        if event.seq != 1 {
            return Err(StoreError::Invalid {
                field: "seq",
                reason: "initial task event must start at seq 1",
            });
        }
        tasks.insert(
            record.task_id,
            StoredTask {
                record: record.clone(),
                last_seq: event.seq,
            },
        );
    }

    state
        .task_events_by_tenant
        .entry(tenant_key)
        .or_default()
        .entry(record.task_id)
        .or_default()
        .push(event.clone());
    Ok(())
}

pub(crate) fn get_task_on_state(
    state: &CoreState,
    tenant_str: &str,
    task_id: TaskId,
) -> Option<TaskRecord> {
    state
        .tasks_by_tenant
        .get(tenant_str)
        .and_then(|m| m.get(&task_id))
        .map(|s| s.record.clone())
}

pub(crate) fn events_from_on_state(
    state: &CoreState,
    tenant_str: &str,
    task_id: TaskId,
    from_seq: u64,
) -> Result<Vec<TaskEventRecord>, StoreError> {
    let _ = i64::try_from(from_seq).map_err(|_| StoreError::Invalid {
        field: "seq",
        reason: "sequence number exceeds i64 range",
    })?;
    let Some(events) = state
        .task_events_by_tenant
        .get(tenant_str)
        .and_then(|m| m.get(&task_id))
    else {
        return Ok(Vec::new());
    };
    let mut out: Vec<TaskEventRecord> = events
        .iter()
        .filter(|e| e.seq >= from_seq)
        .cloned()
        .collect();
    out.sort_by_key(|e| e.seq);
    Ok(out)
}

pub(crate) fn renew_lease_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    task_id: TaskId,
    worker_id: &str,
    expires_at: Timestamp,
) -> Result<bool, StoreError> {
    if worker_id.trim().is_empty() {
        return Err(StoreError::Invalid {
            field: "worker_id",
            reason: "worker_id must not be empty",
        });
    }
    let Some(stored) = state
        .tasks_by_tenant
        .get_mut(tenant_str)
        .and_then(|m| m.get_mut(&task_id))
    else {
        return Ok(false);
    };
    if stored.record.status == TaskStatus::Working
        && stored.record.lease_owner.as_deref() == Some(worker_id)
    {
        stored.record.lease_expires_at = Some(expires_at);
        Ok(true)
    } else {
        Ok(false)
    }
}

pub(crate) fn transition_task_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    req: &TaskTransitionRequest,
) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
    let tenant_key = tenant_str.to_owned();
    let Some(tasks) = state.tasks_by_tenant.get_mut(&tenant_key) else {
        return Err(StoreError::NotFound);
    };
    let Some(stored) = tasks.get_mut(&req.task_id) else {
        return Err(StoreError::NotFound);
    };
    if !stored.record.status.can_transition_to(req.to_status) {
        return Err(StoreError::Conflict);
    }
    let next_seq = stored.last_seq.checked_add(1).ok_or(StoreError::Conflict)?;
    stored.last_seq = next_seq;

    stored.record.status = req.to_status;
    if let Some(ref payload) = req.payload_json {
        stored.record.payload_json = payload.clone();
    }
    if let Some(ref owner) = req.lease_owner {
        stored.record.lease_owner = owner.clone();
    } else if req.to_status != TaskStatus::Working {
        stored.record.lease_owner = None;
    }
    if let Some(exp) = req.lease_expires_at {
        stored.record.lease_expires_at = exp;
    } else if req.to_status != TaskStatus::Working {
        stored.record.lease_expires_at = None;
    }
    stored.record.updated_at = req.now;
    let updated_record = stored.record.clone();

    let event = TaskEventRecord {
        task_id: req.task_id,
        seq: next_seq,
        status: req.to_status,
        payload_json: req.event_payload_json.clone(),
        emitted_at: req.now,
    };
    state
        .task_events_by_tenant
        .entry(tenant_key)
        .or_default()
        .entry(req.task_id)
        .or_default()
        .push(event.clone());
    Ok((updated_record, event))
}

pub(crate) fn list_tasks_on_state(
    state: &CoreState,
    tenant_str: &str,
    filter: &TaskQueryFilter,
) -> Vec<TaskRecord> {
    let Some(tasks) = state.tasks_by_tenant.get(tenant_str) else {
        return Vec::new();
    };
    let mut out: Vec<TaskRecord> = tasks
        .values()
        .filter(|s| filter.status.is_none_or(|st| s.record.status == st))
        .map(|s| s.record.clone())
        .collect();
    out.sort_by_key(|r| r.task_id.to_string());
    if let Some(limit) = filter.limit {
        out.truncate(limit);
    }
    out
}

pub(crate) struct ClaimLeaseResult {
    pub claimed: bool,
    pub reclaimed_expired: bool,
}

pub(crate) fn claim_lease_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    task_id: TaskId,
    worker_id: &str,
    now: Timestamp,
    expires_at: Timestamp,
) -> Result<ClaimLeaseResult, StoreError> {
    if worker_id.trim().is_empty() {
        return Err(StoreError::Invalid {
            field: "worker_id",
            reason: "worker_id must not be empty",
        });
    }
    let Some(stored) = state
        .tasks_by_tenant
        .get_mut(tenant_str)
        .and_then(|m| m.get_mut(&task_id))
    else {
        return Ok(ClaimLeaseResult {
            claimed: false,
            reclaimed_expired: false,
        });
    };
    if stored.record.status != TaskStatus::Working {
        return Ok(ClaimLeaseResult {
            claimed: false,
            reclaimed_expired: false,
        });
    }
    let was_other_owner = stored
        .record
        .lease_owner
        .as_deref()
        .is_some_and(|owner| owner != worker_id);
    let expired_or_unowned = stored.record.lease_owner.is_none()
        || stored.record.lease_owner.as_deref() == Some(worker_id)
        || stored
            .record
            .lease_expires_at
            .is_none_or(|exp| exp.unix_millis() <= now.unix_millis());

    if expired_or_unowned {
        stored.record.lease_owner = Some(worker_id.to_owned());
        stored.record.lease_expires_at = Some(expires_at);
        Ok(ClaimLeaseResult {
            claimed: true,
            reclaimed_expired: was_other_owner,
        })
    } else {
        Ok(ClaimLeaseResult {
            claimed: false,
            reclaimed_expired: false,
        })
    }
}

pub(crate) fn list_recoverable_tasks_on_state(
    state: &CoreState,
    tenant_str: &str,
) -> Vec<TaskRecord> {
    let Some(tasks) = state.tasks_by_tenant.get(tenant_str) else {
        return Vec::new();
    };
    let mut out: Vec<TaskRecord> = tasks
        .values()
        .filter(|s| matches!(s.record.status, TaskStatus::Submitted | TaskStatus::Working))
        .map(|s| s.record.clone())
        .collect();
    out.sort_by_key(|r| r.task_id.to_string());
    out
}

pub(crate) fn expire_stale_approvals_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    now: Timestamp,
    approval_ttl_ms: i64,
) -> Result<Vec<(TaskRecord, TaskEventRecord)>, StoreError> {
    if approval_ttl_ms <= 0 {
        return Err(StoreError::Invalid {
            field: "approval_ttl_ms",
            reason: "approval TTL must be positive",
        });
    }
    let cutoff_ms = now.unix_millis().saturating_sub(approval_ttl_ms);
    let tenant_key = tenant_str.to_owned();
    let Some(tasks) = state.tasks_by_tenant.get_mut(&tenant_key) else {
        return Ok(Vec::new());
    };

    let mut expired_ids: Vec<(String, TaskId)> = tasks
        .iter()
        .filter(|(_, s)| {
            s.record.status == TaskStatus::InputRequired
                && s.record.updated_at.unix_millis() <= cutoff_ms
        })
        .map(|(tid, _)| (tid.to_string(), *tid))
        .collect();
    expired_ids.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::with_capacity(expired_ids.len());
    for (_, tid) in expired_ids {
        if let Some(stored) = tasks.get_mut(&tid) {
            let next_seq = stored.last_seq.checked_add(1).ok_or(StoreError::Conflict)?;
            stored.last_seq = next_seq;
            stored.record.status = TaskStatus::Rejected;
            stored.record.lease_owner = None;
            stored.record.lease_expires_at = None;
            stored.record.updated_at = now;
            let ev = TaskEventRecord {
                task_id: tid,
                seq: next_seq,
                status: TaskStatus::Rejected,
                payload_json: r#"{"reason":"approval_expired"}"#.to_owned(),
                emitted_at: now,
            };
            out.push((stored.record.clone(), ev));
        }
    }

    let events_map = state.task_events_by_tenant.entry(tenant_key).or_default();
    for (rec, ev) in &out {
        events_map.entry(rec.task_id).or_default().push(ev.clone());
    }
    Ok(out)
}

pub(crate) fn prune_terminal_tasks_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    now: Timestamp,
    retention_ms: i64,
) -> Result<usize, StoreError> {
    if retention_ms <= 0 {
        return Err(StoreError::Invalid {
            field: "retention_ms",
            reason: "retention duration must be positive",
        });
    }
    let cutoff_ms = now.unix_millis().saturating_sub(retention_ms);
    let mut pruned_ids = Vec::new();
    if let Some(tasks) = state.tasks_by_tenant.get_mut(tenant_str) {
        tasks.retain(|tid, s| {
            let terminal = matches!(
                s.record.status,
                TaskStatus::Completed
                    | TaskStatus::Failed
                    | TaskStatus::Canceled
                    | TaskStatus::Rejected
            );
            if terminal && s.record.updated_at.unix_millis() <= cutoff_ms {
                pruned_ids.push(*tid);
                false
            } else {
                true
            }
        });
    }
    if let Some(events) = state.task_events_by_tenant.get_mut(tenant_str) {
        for tid in &pruned_ids {
            events.remove(tid);
        }
    }
    Ok(pruned_ids.len())
}

pub(crate) fn checkpoint_progress_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    task_id: TaskId,
    worker_id: &str,
    payload_json: &str,
    event_payload_json: &str,
    now: Timestamp,
) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
    let tenant_key = tenant_str.to_owned();
    let Some(tasks) = state.tasks_by_tenant.get_mut(&tenant_key) else {
        return Err(StoreError::NotFound);
    };
    let Some(stored) = tasks.get_mut(&task_id) else {
        return Err(StoreError::NotFound);
    };
    if stored.record.status != TaskStatus::Working
        || stored.record.lease_owner.as_deref() != Some(worker_id)
    {
        return Err(StoreError::Conflict);
    }
    let next_seq = stored.last_seq.checked_add(1).ok_or(StoreError::Conflict)?;
    stored.last_seq = next_seq;
    stored.record.payload_json = payload_json.to_owned();
    stored.record.updated_at = now;
    let rec = stored.record.clone();
    let ev = TaskEventRecord {
        task_id,
        seq: next_seq,
        status: TaskStatus::Working,
        payload_json: event_payload_json.to_owned(),
        emitted_at: now,
    };
    state
        .task_events_by_tenant
        .entry(tenant_key)
        .or_default()
        .entry(task_id)
        .or_default()
        .push(ev.clone());
    Ok((rec, ev))
}

// ---------------------------------------------------------------------------
// IdempotencyStore 3-state CAS operations on CoreState
// ---------------------------------------------------------------------------

pub(crate) struct IdempotencyReserveResult {
    pub outcome: IdempotencyOutcome,
    pub took_over_stuck_lease: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn idempotency_check_or_reserve_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    now: Timestamp,
    expires_at: Timestamp,
    replica_id: Option<&str>,
    lease_expires_at: Option<Timestamp>,
) -> Result<IdempotencyReserveResult, StoreError> {
    validate_idempotency_key(key)?;
    let rows = state
        .idempotency_by_tenant
        .entry(tenant_str.to_owned())
        .or_default();

    let prev_version = rows.get(key).map_or(0, |e| e.cas_version);

    if let Some(existing) = rows.get_mut(key)
        && existing.record.expires_at > now
    {
        if existing.record.request_hash != request_hash {
            return Ok(IdempotencyReserveResult {
                outcome: IdempotencyOutcome::Conflict,
                took_over_stuck_lease: false,
            });
        }
        match existing.record.status {
            IdempotencyStatus::Completed => {
                return Ok(IdempotencyReserveResult {
                    outcome: IdempotencyOutcome::Replay {
                        result_ref: existing.record.result_ref.clone(),
                    },
                    took_over_stuck_lease: false,
                });
            }
            IdempotencyStatus::InProgress => {
                if existing.lease_expires_at.is_some_and(|exp| now >= exp) {
                    if expires_at <= now {
                        return Err(StoreError::Invalid {
                            field: "expires_at",
                            reason: "must be in the future",
                        });
                    }
                    existing.owner_replica = replica_id.map(ToOwned::to_owned);
                    existing.lease_expires_at = lease_expires_at;
                    existing.record.expires_at = expires_at;
                    existing.cas_version = existing.cas_version.saturating_add(1);
                    return Ok(IdempotencyReserveResult {
                        outcome: IdempotencyOutcome::Reserved,
                        took_over_stuck_lease: true,
                    });
                }
                return Ok(IdempotencyReserveResult {
                    outcome: IdempotencyOutcome::InProgress,
                    took_over_stuck_lease: false,
                });
            }
            IdempotencyStatus::Failed => {
                if expires_at <= now {
                    return Err(StoreError::Invalid {
                        field: "expires_at",
                        reason: "must be in the future",
                    });
                }
                existing.record.status = IdempotencyStatus::InProgress;
                existing.record.result_ref = None;
                existing.record.expires_at = expires_at;
                existing.owner_replica = replica_id.map(ToOwned::to_owned);
                existing.lease_expires_at = lease_expires_at;
                existing.cas_version = existing.cas_version.saturating_add(1);
                return Ok(IdempotencyReserveResult {
                    outcome: IdempotencyOutcome::Reserved,
                    took_over_stuck_lease: false,
                });
            }
        }
    }

    if expires_at <= now {
        return Err(StoreError::Invalid {
            field: "expires_at",
            reason: "must be in the future",
        });
    }

    rows.insert(
        key.to_owned(),
        StoredIdempotencyEntry {
            record: IdempotencyRecord {
                key: key.to_owned(),
                request_hash,
                status: IdempotencyStatus::InProgress,
                result_ref: None,
                expires_at,
            },
            owner_replica: replica_id.map(ToOwned::to_owned),
            lease_expires_at,
            cas_version: prev_version.saturating_add(1),
        },
    );
    Ok(IdempotencyReserveResult {
        outcome: IdempotencyOutcome::Reserved,
        took_over_stuck_lease: false,
    })
}

pub(crate) fn idempotency_complete_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    result_ref: Option<&str>,
    now: Timestamp,
    replica_id: Option<&str>,
) -> Result<(), StoreError> {
    idempotency_finish_on_state(
        state,
        tenant_str,
        key,
        request_hash,
        IdempotencyStatus::Completed,
        result_ref,
        now,
        replica_id,
    )
}

pub(crate) fn idempotency_fail_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    result_ref: Option<&str>,
    now: Timestamp,
    replica_id: Option<&str>,
) -> Result<(), StoreError> {
    idempotency_finish_on_state(
        state,
        tenant_str,
        key,
        request_hash,
        IdempotencyStatus::Failed,
        result_ref,
        now,
        replica_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn idempotency_finish_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    target_status: IdempotencyStatus,
    result_ref: Option<&str>,
    now: Timestamp,
    replica_id: Option<&str>,
) -> Result<(), StoreError> {
    validate_idempotency_key(key)?;
    let Some(rows) = state.idempotency_by_tenant.get_mut(tenant_str) else {
        return Err(StoreError::NotFound);
    };
    let Some(existing) = rows.get_mut(key) else {
        return Err(StoreError::NotFound);
    };
    if existing.record.expires_at <= now {
        rows.remove(key);
        return Err(StoreError::NotFound);
    }
    if existing.record.request_hash != request_hash {
        return Err(StoreError::Conflict);
    }
    if existing.record.status != IdempotencyStatus::InProgress {
        return Err(StoreError::Conflict);
    }
    if let Some(caller_replica) = replica_id
        && existing.owner_replica.as_deref() != Some(caller_replica)
    {
        return Err(StoreError::Conflict);
    }
    existing.record.status = target_status;
    existing.record.result_ref = result_ref.map(ToOwned::to_owned);
    existing.owner_replica = None;
    existing.lease_expires_at = None;
    existing.cas_version = existing.cas_version.saturating_add(1);
    Ok(())
}

pub(crate) fn idempotency_get_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    key: &str,
    now: Timestamp,
) -> Result<Option<IdempotencyRecord>, StoreError> {
    validate_idempotency_key(key)?;
    let Some(rows) = state.idempotency_by_tenant.get_mut(tenant_str) else {
        return Ok(None);
    };
    match rows.get(key) {
        Some(entry) if entry.record.expires_at > now => Ok(Some(entry.record.clone())),
        Some(_) => {
            rows.remove(key);
            Ok(None)
        }
        None => Ok(None),
    }
}

pub(crate) fn idempotency_release_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    replica_id: Option<&str>,
) -> Result<(), StoreError> {
    validate_idempotency_key(key)?;
    let Some(rows) = state.idempotency_by_tenant.get_mut(tenant_str) else {
        return Ok(());
    };
    if let Some(existing) = rows.get(key)
        && existing.record.status == IdempotencyStatus::InProgress
        && existing.record.request_hash == request_hash
        && replica_id.is_none_or(|caller| existing.owner_replica.as_deref() == Some(caller))
    {
        rows.remove(key);
    }
    Ok(())
}

pub(crate) fn idempotency_purge_expired_on_state(
    state: &mut CoreState,
    tenant_str: &str,
    now: Timestamp,
) -> u64 {
    let Some(rows) = state.idempotency_by_tenant.get_mut(tenant_str) else {
        return 0;
    };
    let doomed: Vec<String> = rows
        .iter()
        .filter(|(_, entry)| entry.record.expires_at <= now)
        .map(|(k, _)| k.clone())
        .collect();
    let count = u64::try_from(doomed.len()).unwrap_or(u64::MAX);
    for key in doomed {
        rows.remove(&key);
    }
    count
}

// ---------------------------------------------------------------------------
// AuditLog serialized BLAKE3 hash-chain operations on CoreState
// ---------------------------------------------------------------------------

pub(crate) fn audit_append_on_state(
    state: &mut CoreState,
    chain_key: &str,
    entry: &crate::audit::AuditEntry,
) -> Result<AuditRecord, StoreError> {
    validate_entry(entry)?;
    let (prev_seq, prev_hash) = state
        .audit_chains
        .get(chain_key)
        .and_then(|rows| rows.last())
        .map_or((0, GENESIS_HASH), |rec| (rec.seq, rec.hash));
    let seq = prev_seq.checked_add(1).ok_or(StoreError::QuotaExceeded)?;
    let hash = compute_record_hash(chain_key, seq, entry, &prev_hash)?;
    let record = AuditRecord {
        seq,
        entry: entry.clone(),
        prev_hash,
        hash,
    };
    state
        .audit_chains
        .entry(chain_key.to_owned())
        .or_default()
        .push(record.clone());
    Ok(record)
}

pub(crate) fn audit_head_on_state(state: &CoreState, chain_key: &str) -> Option<(u64, [u8; 32])> {
    state
        .audit_chains
        .get(chain_key)
        .and_then(|rows| rows.last())
        .map(|rec| (rec.seq, rec.hash))
}

pub(crate) fn audit_verify_on_state(
    state: &CoreState,
    chain_key: &str,
    last_n: Option<u64>,
) -> Result<AuditVerifyReport, StoreError> {
    let Some(rows) = state.audit_chains.get(chain_key) else {
        return Ok(AuditVerifyReport::Intact {
            head_seq: 0,
            head_hash: GENESIS_HASH,
        });
    };
    if rows.is_empty() {
        return Ok(AuditVerifyReport::Intact {
            head_seq: 0,
            head_hash: GENESIS_HASH,
        });
    }
    let max_seq = rows.iter().map(|r| r.seq).max().unwrap_or(0);
    let (start_seq, initial_prev) = match last_n {
        Some(0) => {
            let last = rows.last().ok_or(StoreError::Corrupt)?;
            return Ok(AuditVerifyReport::Intact {
                head_seq: last.seq,
                head_hash: last.hash,
            });
        }
        Some(n) if max_seq > n => {
            let start = max_seq - n + 1;
            let pred_seq = start - 1;
            let Some(pred) = rows.iter().find(|r| r.seq == pred_seq) else {
                return Ok(AuditVerifyReport::Inconsistent {
                    seq: pred_seq,
                    reason: format!(
                        "missing predecessor seq {pred_seq} required to anchor last_n window"
                    ),
                });
            };
            (start, pred.hash)
        }
        _ => (1u64, GENESIS_HASH),
    };
    let slice: Vec<AuditRecord> = rows
        .iter()
        .filter(|r| r.seq >= start_seq)
        .cloned()
        .collect();
    Ok(verify_ordered_records(
        chain_key,
        &slice,
        start_seq,
        initial_prev,
    ))
}

pub(crate) fn audit_list_on_state(
    state: &CoreState,
    chain_key: &str,
    from_seq: u64,
    limit: usize,
) -> Result<Vec<AuditRecord>, StoreError> {
    if from_seq == 0 {
        return Err(StoreError::Invalid {
            field: "from_seq",
            reason: "audit sequence numbers are 1-based",
        });
    }
    let Some(rows) = state.audit_chains.get(chain_key) else {
        return Ok(Vec::new());
    };
    Ok(rows
        .iter()
        .filter(|rec| rec.seq >= from_seq)
        .take(limit)
        .cloned()
        .collect())
}
