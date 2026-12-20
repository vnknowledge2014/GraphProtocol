//! `ContextStore` and `ContextMaintenance` implementation backed by SurrealDB 3.x (`ADR-020`,
//! `INV-09`, `ING-065`, `ING-066`, `ING-067`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::clock::{Clock, Timestamp};
use gap_core::ids::{TaskId, TenantScope};
use gap_core::net::OutboundHttpTransport;
use uuid::Uuid;

use crate::audit::canonical::hex_encode_32;
use crate::error::StoreError;
use crate::state_model::{
    CoreState, StoredEdgeVersion, StoredNodeVersion, counts_on_state, delete_node_on_state,
    get_edge_on_state, get_node_on_state, mint_uuid_v7_with_seq, purge_expired_on_state,
    put_batch_on_state, search_nodes_on_state, tombstone_node_on_state,
    tombstone_task_nodes_on_state, traverse_on_state,
};
use crate::store::{ContextMaintenance, ContextStore};
use crate::surreal::schema::{SURREAL_SCHEMA_SURREALQL, tenant_record_key};
use crate::surreal::transport::{
    HttpSurrealTransport, InMemorySurrealEngine, SharedEngine, SurrealConfig, SurrealTransport,
    surreal_statement_result,
};
use crate::types::{
    BatchResult, Caller, Edge, EdgeId, GraphCounts, NewEdge, NewNode, Node, NodeId, PurgePolicy,
    PurgeReport, TraverseQuery, TraverseResult, normalize_timestamp, timestamp_to_micros,
};

/// SurrealDB 3.x implementation of [`ContextStore`], [`ContextMaintenance`], [`crate::TaskStore`],
/// [`crate::IdempotencyStore`], and [`crate::AuditLog`] (`ADR-020`).
///
/// Shares one transactional Surreal engine and optional remote HTTP `/sql` transport so callers
/// can run purely offline deterministic suites or mirror DDL and queries against an external
/// SurrealDB 3.x server without bringing BSL-1.1 Rust crates into default workspace builds.
pub struct SurrealContextStore {
    pub(crate) config: SurrealConfig,
    pub(crate) engine: SharedEngine,
    pub(crate) remote: Option<Arc<dyn SurrealTransport>>,
    pub(crate) clock: Arc<dyn Clock>,
    uuid_seq: AtomicU64,
}

impl std::fmt::Debug for SurrealContextStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SurrealContextStore")
            .field("namespace", &self.config.namespace)
            .field("database", &self.config.database)
            .field("remote_configured", &self.remote.is_some())
            .finish_non_exhaustive()
    }
}

impl SurrealContextStore {
    /// Opens a [`SurrealContextStore`] configured with `config` and deterministic `clock`.
    ///
    /// Runs purely on the embedded transactional engine when `config.endpoint` is `None`. Fails
    /// closed when `config.endpoint` is `Some(...)` because remote SurrealDB HTTP `/sql` endpoints
    /// require an explicit `EgressGuard`-enforced [`OutboundHttpTransport`] via
    /// [`Self::open_with_http_transport`] (`ADR-033 §3`, `ARC-007`, `SEC-075`).
    pub fn open(config: SurrealConfig, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        let remote: Option<Arc<dyn SurrealTransport>> = match &config.endpoint {
            Some(_) => Some(Arc::new(HttpSurrealTransport::new(&config)?)),
            None => None,
        };
        let engine = Arc::new(InMemorySurrealEngine::new());
        let _ = engine.execute_surrealql(SURREAL_SCHEMA_SURREALQL);
        Ok(Self {
            config,
            engine,
            remote,
            clock,
            uuid_seq: AtomicU64::new(0),
        })
    }

    /// Opens a [`SurrealContextStore`] injecting an `EgressGuard`-pinned
    /// [`OutboundHttpTransport`] (e.g. `gap_net::GapNetHttpTransport`) for remote HTTP(S) `/sql`
    /// communication (`ADR-033 §3`, `ARC-007`, `SEC-075`).
    pub fn open_with_http_transport(
        config: SurrealConfig,
        clock: Arc<dyn Clock>,
        http_transport: Arc<dyn OutboundHttpTransport>,
    ) -> Result<Self, StoreError> {
        let remote: Option<Arc<dyn SurrealTransport>> = match &config.endpoint {
            Some(_) => Some(Arc::new(HttpSurrealTransport::with_transport(
                &config,
                http_transport,
            )?)),
            None => None,
        };
        let engine = Arc::new(InMemorySurrealEngine::new());
        let _ = engine.execute_surrealql(SURREAL_SCHEMA_SURREALQL);
        Ok(Self {
            config,
            engine,
            remote,
            clock,
            uuid_seq: AtomicU64::new(0),
        })
    }

    /// Creates a [`SurrealContextStore`] using a custom [`SurrealTransport`] alongside the
    /// transactional state engine (useful for testing remote DDL/query emission offline).
    pub fn open_with_transport(
        config: SurrealConfig,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn SurrealTransport>,
    ) -> Result<Self, StoreError> {
        let engine = Arc::new(InMemorySurrealEngine::new());
        let _ = engine.execute_surrealql(SURREAL_SCHEMA_SURREALQL);
        Ok(Self {
            config,
            engine,
            remote: Some(transport),
            clock,
            uuid_seq: AtomicU64::new(0),
        })
    }

    /// Sends the idempotent `SURREAL_SCHEMA_SURREALQL` DDL to the configured remote transport (or
    /// records it in the embedded engine when offline).
    pub fn ensure_schema(&self) -> Result<(), StoreError> {
        if let Some(ref transport) = self.remote {
            let _ = transport.execute_surrealql(SURREAL_SCHEMA_SURREALQL)?;
        } else {
            let _ = self.engine.execute_surrealql(SURREAL_SCHEMA_SURREALQL)?;
        }
        Ok(())
    }

    /// Returns a cloned handle to the underlying shared engine so callers can construct companion
    /// [`crate::surreal::SurrealTaskStore`], [`crate::surreal::SurrealIdempotencyStore`], and
    /// [`crate::surreal::SurrealAuditLog`] handles over the same tenant state.
    pub(crate) fn shared_engine(&self) -> SharedEngine {
        Arc::clone(&self.engine)
    }

    /// Returns the injected [`Clock`] handle.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub(crate) fn mint_uuid_v7(&self) -> Uuid {
        let seq = self.uuid_seq.fetch_add(1, Ordering::Relaxed);
        mint_uuid_v7_with_seq(self.clock.unix_millis(), seq)
    }
}

impl ContextStore for SurrealContextStore {
    fn put_batch(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        nodes: &[NewNode],
        edges: &[NewEdge],
    ) -> Result<BatchResult, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let tenant_str = tenant.tenant().as_str();
        let mut guard = self.engine.write()?;
        if let Some(ref transport) = self.remote {
            let mut staged = guard.core.clone();
            let result = put_batch_on_state(
                &mut staged,
                tenant_str,
                writer,
                nodes,
                edges,
                now_us,
                self.config.max_nodes_per_tenant,
                self.config.max_edges_per_tenant,
                || self.mint_uuid_v7(),
            )?;
            let stmts = build_tenant_diff_surrealql(&guard.core, &staged, tenant_str);
            execute_remote_transaction(transport.as_ref(), &stmts)?;
            guard.core = staged;
            Ok(result)
        } else {
            put_batch_on_state(
                &mut guard.core,
                tenant_str,
                writer,
                nodes,
                edges,
                now_us,
                self.config.max_nodes_per_tenant,
                self.config.max_edges_per_tenant,
                || self.mint_uuid_v7(),
            )
        }
    }

    fn get_node(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        id: &NodeId,
        as_of: Option<Timestamp>,
    ) -> Result<Option<Node>, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let as_of_us = match as_of {
            Some(ts) => timestamp_to_micros(normalize_timestamp(ts)?),
            None => now_us,
        };
        let guard = self.engine.read()?;
        get_node_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            caller,
            id,
            now_us,
            as_of_us,
        )
    }

    fn get_edge(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        id: &EdgeId,
        as_of: Option<Timestamp>,
    ) -> Result<Option<Edge>, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let as_of_us = match as_of {
            Some(ts) => timestamp_to_micros(normalize_timestamp(ts)?),
            None => now_us,
        };
        let guard = self.engine.read()?;
        get_edge_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            caller,
            id,
            now_us,
            as_of_us,
        )
    }

    fn tombstone_node(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        id: &NodeId,
    ) -> Result<(), StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let tenant_str = tenant.tenant().as_str();
        let mut guard = self.engine.write()?;
        if let Some(ref transport) = self.remote {
            let mut staged = guard.core.clone();
            tombstone_node_on_state(&mut staged, tenant_str, writer, id, now_us)?;
            let stmts = build_tenant_diff_surrealql(&guard.core, &staged, tenant_str);
            execute_remote_transaction(transport.as_ref(), &stmts)?;
            guard.core = staged;
            Ok(())
        } else {
            tombstone_node_on_state(&mut guard.core, tenant_str, writer, id, now_us)
        }
    }

    fn delete_node(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        id: &NodeId,
    ) -> Result<(), StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let tenant_str = tenant.tenant().as_str();
        let mut guard = self.engine.write()?;
        if let Some(ref transport) = self.remote {
            let mut staged = guard.core.clone();
            delete_node_on_state(&mut staged, tenant_str, writer, id, now_us)?;
            let stmts = build_tenant_diff_surrealql(&guard.core, &staged, tenant_str);
            execute_remote_transaction(transport.as_ref(), &stmts)?;
            guard.core = staged;
            Ok(())
        } else {
            delete_node_on_state(&mut guard.core, tenant_str, writer, id, now_us)
        }
    }

    fn counts(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        as_of: Option<Timestamp>,
    ) -> Result<GraphCounts, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let as_of_us = match as_of {
            Some(ts) => timestamp_to_micros(normalize_timestamp(ts)?),
            None => now_us,
        };
        let guard = self.engine.read()?;
        counts_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            caller,
            now_us,
            as_of_us,
        )
    }

    fn traverse(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        query: &TraverseQuery,
    ) -> Result<TraverseResult, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let guard = self.engine.read()?;
        traverse_on_state(&guard.core, tenant.tenant().as_str(), caller, query, now_us)
    }

    fn search_nodes(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        query: &str,
        limit: u32,
        as_of: Option<Timestamp>,
    ) -> Result<Vec<Node>, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let as_of_us = match as_of {
            Some(ts) => timestamp_to_micros(normalize_timestamp(ts)?),
            None => now_us,
        };
        let guard = self.engine.read()?;
        search_nodes_on_state(
            &guard.core,
            tenant.tenant().as_str(),
            caller,
            query,
            limit,
            now_us,
            as_of_us,
        )
    }
}

impl ContextMaintenance for SurrealContextStore {
    fn tombstone_task_nodes(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
    ) -> Result<u64, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let tenant_str = tenant.tenant().as_str();
        let mut guard = self.engine.write()?;
        if let Some(ref transport) = self.remote {
            let mut staged = guard.core.clone();
            let count = tombstone_task_nodes_on_state(&mut staged, tenant_str, task_id, now_us)?;
            let stmts = build_tenant_diff_surrealql(&guard.core, &staged, tenant_str);
            execute_remote_transaction(transport.as_ref(), &stmts)?;
            guard.core = staged;
            Ok(count)
        } else {
            tombstone_task_nodes_on_state(&mut guard.core, tenant_str, task_id, now_us)
        }
    }

    fn purge_expired(&self, policy: &PurgePolicy) -> Result<PurgeReport, StoreError> {
        let now_us = timestamp_to_micros(normalize_timestamp(self.clock.now_timestamp())?);
        let mut guard = self.engine.write()?;
        if let Some(ref transport) = self.remote {
            let mut staged = guard.core.clone();
            let report = purge_expired_on_state(&mut staged, policy, now_us)?;
            let mut tenants: BTreeSet<String> = guard
                .core
                .nodes_by_tenant
                .keys()
                .chain(guard.core.edges_by_tenant.keys())
                .chain(staged.nodes_by_tenant.keys())
                .chain(staged.edges_by_tenant.keys())
                .cloned()
                .collect();
            let mut stmts = Vec::new();
            for tenant_str in std::mem::take(&mut tenants) {
                stmts.extend(build_tenant_diff_surrealql(
                    &guard.core,
                    &staged,
                    &tenant_str,
                ));
            }
            execute_remote_transaction(transport.as_ref(), &stmts)?;
            guard.core = staged;
            Ok(report)
        } else {
            purge_expired_on_state(&mut guard.core, policy, now_us)
        }
    }
}

fn node_version_key(tenant: &str, id: &str, valid_from_us: i64) -> String {
    tenant_record_key("nodes", tenant, &format!("{id}:{valid_from_us}"))
}

fn edge_version_key(tenant: &str, id: &str, valid_from_us: i64) -> String {
    tenant_record_key("edges", tenant, &format!("{id}:{valid_from_us}"))
}

fn node_content_json(tenant: &str, node: &StoredNodeVersion) -> serde_json::Value {
    serde_json::json!({
        "tenant": tenant,
        "id": node.id,
        "node_type": node.node_type,
        "label": node.label,
        "summary": node.summary,
        "props_json": node.props_json,
        "scope": node.scope.as_str(),
        "base_scope": node.base_scope.as_str(),
        "owner_principal": node.owner_principal,
        "task_id": node.task_id.map(|t| t.to_string()),
        "group_name": node.group_name,
        "expires_at_us": node.expires_at_us,
        "prov_source": node.prov_source,
        "prov_desc_hash": node.prov_desc_hash,
        "prov_confidence": node.prov_confidence,
        "prov_extracted_at_us": node.prov_extracted_at_us,
        "prov_agent": node.prov_agent,
        "valid_from_us": node.valid_from_us,
        "valid_to_us": node.valid_to_us,
        "content_hash": hex_encode_32(&node.content_hash),
    })
}

fn edge_content_json(tenant: &str, edge: &StoredEdgeVersion) -> serde_json::Value {
    serde_json::json!({
        "tenant": tenant,
        "id": edge.id,
        "edge_type": edge.edge_type,
        "from_id": edge.from_id,
        "to_id": edge.to_id,
        "props_json": edge.props_json,
        "confidence": edge.confidence,
        "resolution": edge.resolution.as_str(),
        "prov_source": edge.prov_source,
        "prov_desc_hash": edge.prov_desc_hash,
        "prov_confidence": edge.prov_confidence,
        "prov_extracted_at_us": edge.prov_extracted_at_us,
        "prov_agent": edge.prov_agent,
        "valid_from_us": edge.valid_from_us,
        "valid_to_us": edge.valid_to_us,
        "content_hash": hex_encode_32(&edge.content_hash),
    })
}

fn build_tenant_diff_surrealql(before: &CoreState, after: &CoreState, tenant: &str) -> Vec<String> {
    use std::collections::HashMap;

    let mut stmts = Vec::new();

    let before_nodes = before
        .nodes_by_tenant
        .get(tenant)
        .map_or(&[][..], Vec::as_slice);
    let after_nodes = after
        .nodes_by_tenant
        .get(tenant)
        .map_or(&[][..], Vec::as_slice);
    let mut after_node_map: HashMap<(&str, i64), &StoredNodeVersion> =
        HashMap::with_capacity(after_nodes.len());
    for n in after_nodes {
        after_node_map.insert((n.id.as_str(), n.valid_from_us), n);
    }
    let mut before_node_keys: BTreeSet<(&str, i64)> = BTreeSet::new();
    for b in before_nodes {
        let key = (b.id.as_str(), b.valid_from_us);
        before_node_keys.insert(key);
        let rec_id = node_version_key(tenant, &b.id, b.valid_from_us);
        match after_node_map.get(&key) {
            None => stmts.push(format!("DELETE {rec_id};")),
            Some(a) if a.valid_to_us != b.valid_to_us => match a.valid_to_us {
                Some(vt) => stmts.push(format!("UPDATE {rec_id} SET valid_to_us = {vt};")),
                None => stmts.push(format!("UPDATE {rec_id} SET valid_to_us = NONE;")),
            },
            Some(_) => {}
        }
    }
    for a in after_nodes {
        if !before_node_keys.contains(&(a.id.as_str(), a.valid_from_us)) {
            let rec_id = node_version_key(tenant, &a.id, a.valid_from_us);
            let content = node_content_json(tenant, a);
            stmts.push(format!("CREATE {rec_id} CONTENT {content};"));
        }
    }

    let before_edges = before
        .edges_by_tenant
        .get(tenant)
        .map_or(&[][..], Vec::as_slice);
    let after_edges = after
        .edges_by_tenant
        .get(tenant)
        .map_or(&[][..], Vec::as_slice);
    let mut after_edge_map: HashMap<(&str, i64), &StoredEdgeVersion> =
        HashMap::with_capacity(after_edges.len());
    for e in after_edges {
        after_edge_map.insert((e.id.as_str(), e.valid_from_us), e);
    }
    let mut before_edge_keys: BTreeSet<(&str, i64)> = BTreeSet::new();
    for b in before_edges {
        let key = (b.id.as_str(), b.valid_from_us);
        before_edge_keys.insert(key);
        let rec_id = edge_version_key(tenant, &b.id, b.valid_from_us);
        match after_edge_map.get(&key) {
            None => stmts.push(format!("DELETE {rec_id};")),
            Some(a) if a.valid_to_us != b.valid_to_us => match a.valid_to_us {
                Some(vt) => stmts.push(format!("UPDATE {rec_id} SET valid_to_us = {vt};")),
                None => stmts.push(format!("UPDATE {rec_id} SET valid_to_us = NONE;")),
            },
            Some(_) => {}
        }
    }
    for a in after_edges {
        if !before_edge_keys.contains(&(a.id.as_str(), a.valid_from_us)) {
            let rec_id = edge_version_key(tenant, &a.id, a.valid_from_us);
            let content = edge_content_json(tenant, a);
            stmts.push(format!("CREATE {rec_id} CONTENT {content};"));
        }
    }

    if !stmts.is_empty() {
        let stats = after
            .stats_by_tenant
            .get(tenant)
            .copied()
            .unwrap_or_default();
        let stats_key = tenant_record_key("tenant_stats", tenant, tenant);
        let stats_json = serde_json::json!({
            "tenant": tenant,
            "active_nodes": stats.active_nodes,
            "active_edges": stats.active_edges,
        });
        stmts.push(format!("UPSERT {stats_key} CONTENT {stats_json};"));
    }

    stmts
}

fn execute_remote_transaction(
    transport: &dyn SurrealTransport,
    stmts: &[String],
) -> Result<(), StoreError> {
    if stmts.is_empty() {
        return Ok(());
    }
    let mut sql = String::from("BEGIN TRANSACTION;\n");
    for stmt in stmts {
        sql.push_str(stmt);
        sql.push('\n');
    }
    sql.push_str("COMMIT TRANSACTION;");
    let responses = transport.execute_surrealql(&sql)?;
    if responses.is_empty() {
        return Err(StoreError::Backend);
    }
    for idx in 0..responses.len() {
        let _ = surreal_statement_result(&responses, idx)?;
    }
    Ok(())
}
