//! Multi-replica [`DistributedStore`] implementing all 4 `gap-store` persistence traits (`INV-09`).

use std::sync::Arc;
use std::time::Duration;

use gap_core::clock::{Clock, Timestamp};
use gap_core::ids::{TaskId, TenantScope};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditChain, AuditEntry, AuditLog, AuditRecord, AuditVerifyReport};
use crate::distributed::transport::{
    AuditChainSelector, DistributedRequest, DistributedResponse, DistributedStoreTransport,
    block_on_store_future,
};
use crate::error::StoreError;
use crate::idempotency::{
    IdempotencyOutcome, IdempotencyRecord, IdempotencyStore, request_fingerprint,
};
use crate::store::{ContextMaintenance, ContextStore};
use crate::tasks::{
    TaskEventRecord, TaskQueryFilter, TaskRecord, TaskStore, TaskTransitionRequest,
};
use crate::types::{
    BatchResult, Caller, DEFAULT_MAX_EDGES_PER_TENANT, DEFAULT_MAX_NODES_PER_TENANT, Edge, EdgeId,
    GraphCounts, NewEdge, NewNode, Node, NodeId, PurgePolicy, PurgeReport, TraverseQuery,
    TraverseResult,
};

/// Default TTL after which an abandoned `InProgress` idempotency lease may be reclaimed by another
/// gateway replica (`30 s`).
pub const DEFAULT_IDEMPOTENCY_LEASE_TTL: Duration = Duration::from_secs(30);

/// Configuration for a [`DistributedStore`] gateway replica handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedStoreConfig {
    /// Stable replica identifier (`"replica-a"`, pod hostname, etc.) used for idempotency lease fencing.
    pub replica_id: String,
    /// Stuck-lease TTL for `InProgress` idempotency reservations (`> 0`).
    pub idempotency_lease_ttl: Duration,
    /// Per-tenant active node ceiling (`ING-064`).
    pub max_nodes_per_tenant: u64,
    /// Per-tenant active edge ceiling (`ING-064`).
    pub max_edges_per_tenant: u64,
}

impl Default for DistributedStoreConfig {
    fn default() -> Self {
        Self {
            replica_id: "replica-0".to_owned(),
            idempotency_lease_ttl: DEFAULT_IDEMPOTENCY_LEASE_TTL,
            max_nodes_per_tenant: DEFAULT_MAX_NODES_PER_TENANT,
            max_edges_per_tenant: DEFAULT_MAX_EDGES_PER_TENANT,
        }
    }
}

impl DistributedStoreConfig {
    /// Builds a config for a named gateway replica with default lease TTL and quota caps.
    #[must_use]
    pub fn for_replica(replica_id: impl Into<String>) -> Self {
        Self {
            replica_id: replica_id.into(),
            ..Self::default()
        }
    }

    /// Validates configuration invariants before constructing [`DistributedStore`].
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.replica_id.trim().is_empty() || self.replica_id.len() > 256 {
            return Err(StoreError::Invalid {
                field: "replica_id",
                reason: "replica_id must be 1..=256 non-whitespace bytes",
            });
        }
        if self.idempotency_lease_ttl.is_zero() {
            return Err(StoreError::Invalid {
                field: "idempotency_lease_ttl",
                reason: "idempotency_lease_ttl must be greater than zero",
            });
        }
        if self.max_nodes_per_tenant == 0 {
            return Err(StoreError::Invalid {
                field: "max_nodes_per_tenant",
                reason: "max_nodes_per_tenant must be positive",
            });
        }
        if self.max_edges_per_tenant == 0 {
            return Err(StoreError::Invalid {
                field: "max_edges_per_tenant",
                reason: "max_edges_per_tenant must be positive",
            });
        }
        Ok(())
    }
}

/// Distributed gateway store handle backed by any [`DistributedStoreTransport`].
///
/// Implements ALL 4 persistence traits (`ContextStore` + `ContextMaintenance`, `TaskStore`,
/// `IdempotencyStore`, `AuditLog`) against a shared remote/cluster transport without raw network
/// dependencies or holding locks across `.await` (`INV-02`, `INV-09`).
#[derive(Debug, Clone)]
pub struct DistributedStore<T> {
    transport: T,
    clock: Arc<dyn Clock>,
    config: DistributedStoreConfig,
}

impl<T: DistributedStoreTransport> DistributedStore<T> {
    /// Validates `config` and constructs a new distributed store handle for a gateway replica.
    pub fn try_new(
        transport: T,
        clock: Arc<dyn Clock>,
        config: DistributedStoreConfig,
    ) -> Result<Self, StoreError> {
        config.validate()?;
        Ok(Self {
            transport,
            clock,
            config,
        })
    }

    /// Constructs a distributed store handle with default configuration (`replica-0`, `30 s` lease TTL).
    #[must_use]
    pub fn new(transport: T, clock: Arc<dyn Clock>) -> Self {
        Self {
            transport,
            clock,
            config: DistributedStoreConfig::default(),
        }
    }

    /// Returns a clone of the configured replica ID.
    #[must_use]
    pub fn replica_id(&self) -> &str {
        &self.config.replica_id
    }

    /// Returns a reference to the underlying distributed transport.
    #[must_use]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the injected configuration.
    #[must_use]
    pub fn config(&self) -> &DistributedStoreConfig {
        &self.config
    }

    /// Executes an arbitrary [`DistributedRequest`] asynchronously on the backing transport.
    pub async fn execute_async(
        &self,
        request: DistributedRequest,
    ) -> Result<DistributedResponse, StoreError> {
        self.transport.execute(request).await
    }

    /// Async helper for payload-hashed 3-state CAS idempotency check/reservation (`BLAKE3`).
    pub async fn check_or_reserve_with_payload_async(
        &self,
        tenant: &TenantScope,
        key: &str,
        payload_bytes: &[u8],
        expires_at: Timestamp,
    ) -> Result<IdempotencyOutcome, StoreError> {
        let now = self.clock.now_timestamp();
        let request_hash = request_fingerprint(payload_bytes);
        let lease_expires_at = self.compute_lease_expiry(now, expires_at)?;
        let resp = self
            .transport
            .execute(DistributedRequest::IdempotencyCheckOrReserve {
                tenant: tenant.clone(),
                key: key.to_owned(),
                request_hash,
                now,
                expires_at,
                replica_id: Some(self.config.replica_id.clone()),
                lease_expires_at: Some(lease_expires_at),
            })
            .await?;
        match resp {
            DistributedResponse::IdempotencyOutcome(outcome) => Ok(outcome),
            _ => Err(StoreError::Backend),
        }
    }

    /// Async helper to append to a serialized BLAKE3 hash-chained audit log (`SEC-090`).
    pub async fn append_chain_async(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        let resp = self
            .transport
            .execute(DistributedRequest::AuditAppend {
                chain: AuditChainSelector::from(chain),
                entry: entry.clone(),
            })
            .await?;
        match resp {
            DistributedResponse::AuditRecord(rec) => Ok(rec),
            _ => Err(StoreError::Backend),
        }
    }

    /// Reads ordered audit records starting from `from_seq` (`>= 1`).
    pub fn list_audit_records(
        &self,
        chain: &AuditChain,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, StoreError> {
        let resp = block_on_store_future(self.transport.execute(DistributedRequest::AuditList {
            chain: AuditChainSelector::from(chain),
            from_seq,
            limit,
        }))?;
        match resp {
            DistributedResponse::AuditRecords(rows) => Ok(rows),
            _ => Err(StoreError::Backend),
        }
    }

    fn compute_lease_expiry(
        &self,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<Timestamp, StoreError> {
        let ttl_nanos =
            i128::try_from(self.config.idempotency_lease_ttl.as_nanos()).map_err(|_| {
                StoreError::Invalid {
                    field: "idempotency_lease_ttl",
                    reason: "duration overflows timestamp range",
                }
            })?;
        let candidate_nanos = now.unix_nanos().saturating_add(ttl_nanos);
        let bounded_nanos = candidate_nanos.min(expires_at.unix_nanos());
        Timestamp::from_unix_nanos(bounded_nanos).map_err(|_| StoreError::Invalid {
            field: "expires_at",
            reason: "lease timestamp outside representable RFC 3339 range",
        })
    }

    fn call_sync(&self, request: DistributedRequest) -> Result<DistributedResponse, StoreError> {
        block_on_store_future(self.transport.execute(request))
    }
}

impl<T: DistributedStoreTransport> ContextStore for DistributedStore<T> {
    fn put_batch(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        nodes: &[NewNode],
        edges: &[NewEdge],
    ) -> Result<BatchResult, StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::PutBatch {
            tenant: tenant.clone(),
            writer: writer.clone(),
            nodes: nodes.to_vec(),
            edges: edges.to_vec(),
            now,
            max_nodes_per_tenant: self.config.max_nodes_per_tenant,
            max_edges_per_tenant: self.config.max_edges_per_tenant,
        })?;
        match resp {
            DistributedResponse::Batch(res) => Ok(res),
            _ => Err(StoreError::Backend),
        }
    }

    fn get_node(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        id: &NodeId,
        as_of: Option<Timestamp>,
    ) -> Result<Option<Node>, StoreError> {
        let now = self.clock.now_timestamp();
        let resolved_as_of = as_of.unwrap_or(now);
        let resp = self.call_sync(DistributedRequest::GetNode {
            tenant: tenant.clone(),
            caller: caller.clone(),
            id: id.clone(),
            now,
            as_of: resolved_as_of,
        })?;
        match resp {
            DistributedResponse::OptionalNode(node) => Ok(node),
            _ => Err(StoreError::Backend),
        }
    }

    fn get_edge(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        id: &EdgeId,
        as_of: Option<Timestamp>,
    ) -> Result<Option<Edge>, StoreError> {
        let now = self.clock.now_timestamp();
        let resolved_as_of = as_of.unwrap_or(now);
        let resp = self.call_sync(DistributedRequest::GetEdge {
            tenant: tenant.clone(),
            caller: caller.clone(),
            id: id.clone(),
            now,
            as_of: resolved_as_of,
        })?;
        match resp {
            DistributedResponse::OptionalEdge(edge) => Ok(edge),
            _ => Err(StoreError::Backend),
        }
    }

    fn tombstone_node(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        id: &NodeId,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::TombstoneNode {
            tenant: tenant.clone(),
            writer: writer.clone(),
            id: id.clone(),
            now,
        })?;
        match resp {
            DistributedResponse::Unit => Ok(()),
            _ => Err(StoreError::Backend),
        }
    }

    fn delete_node(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        id: &NodeId,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::DeleteNode {
            tenant: tenant.clone(),
            writer: writer.clone(),
            id: id.clone(),
            now,
        })?;
        match resp {
            DistributedResponse::Unit => Ok(()),
            _ => Err(StoreError::Backend),
        }
    }

    fn counts(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        as_of: Option<Timestamp>,
    ) -> Result<GraphCounts, StoreError> {
        let now = self.clock.now_timestamp();
        let resolved_as_of = as_of.unwrap_or(now);
        let resp = self.call_sync(DistributedRequest::Counts {
            tenant: tenant.clone(),
            caller: caller.clone(),
            now,
            as_of: resolved_as_of,
        })?;
        match resp {
            DistributedResponse::Counts(counts) => Ok(counts),
            _ => Err(StoreError::Backend),
        }
    }

    fn traverse(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        query: &TraverseQuery,
    ) -> Result<TraverseResult, StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::Traverse {
            tenant: tenant.clone(),
            caller: caller.clone(),
            query: query.clone(),
            now,
        })?;
        match resp {
            DistributedResponse::Traverse(res) => Ok(res),
            _ => Err(StoreError::Backend),
        }
    }

    fn search_nodes(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        query: &str,
        limit: u32,
        as_of: Option<Timestamp>,
    ) -> Result<Vec<Node>, StoreError> {
        let now = self.clock.now_timestamp();
        let resolved_as_of = as_of.unwrap_or(now);
        let resp = self.call_sync(DistributedRequest::SearchNodes {
            tenant: tenant.clone(),
            caller: caller.clone(),
            query: query.to_owned(),
            limit,
            now,
            as_of: resolved_as_of,
        })?;
        match resp {
            DistributedResponse::Nodes(nodes) => Ok(nodes),
            _ => Err(StoreError::Backend),
        }
    }
}

impl<T: DistributedStoreTransport> ContextMaintenance for DistributedStore<T> {
    fn tombstone_task_nodes(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
    ) -> Result<u64, StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::TombstoneTaskNodes {
            tenant: tenant.clone(),
            task_id,
            now,
        })?;
        match resp {
            DistributedResponse::Count(count) => Ok(count),
            _ => Err(StoreError::Backend),
        }
    }

    fn purge_expired(&self, policy: &PurgePolicy) -> Result<PurgeReport, StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::PurgeExpired {
            policy: *policy,
            now,
        })?;
        match resp {
            DistributedResponse::PurgeReport(report) => Ok(report),
            _ => Err(StoreError::Backend),
        }
    }
}

impl<T: DistributedStoreTransport> TaskStore for DistributedStore<T> {
    fn put_task(
        &self,
        tenant: &TenantScope,
        record: &TaskRecord,
        event: &TaskEventRecord,
    ) -> Result<(), StoreError> {
        let resp = self.call_sync(DistributedRequest::PutTask {
            tenant: tenant.clone(),
            record: record.clone(),
            event: event.clone(),
        })?;
        match resp {
            DistributedResponse::Unit => Ok(()),
            _ => Err(StoreError::Backend),
        }
    }

    fn get_task(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
    ) -> Result<Option<TaskRecord>, StoreError> {
        let resp = self.call_sync(DistributedRequest::GetTask {
            tenant: tenant.clone(),
            task_id,
        })?;
        match resp {
            DistributedResponse::OptionalTask(rec) => Ok(rec),
            _ => Err(StoreError::Backend),
        }
    }

    fn events_from(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        from_seq: u64,
    ) -> Result<Vec<TaskEventRecord>, StoreError> {
        let resp = self.call_sync(DistributedRequest::EventsFrom {
            tenant: tenant.clone(),
            task_id,
            from_seq,
        })?;
        match resp {
            DistributedResponse::TaskEvents(events) => Ok(events),
            _ => Err(StoreError::Backend),
        }
    }

    fn renew_lease(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, StoreError> {
        let resp = self.call_sync(DistributedRequest::RenewLease {
            tenant: tenant.clone(),
            task_id,
            worker_id: worker_id.to_owned(),
            expires_at,
        })?;
        match resp {
            DistributedResponse::Bool(ok) => Ok(ok),
            _ => Err(StoreError::Backend),
        }
    }

    fn transition_task(
        &self,
        tenant: &TenantScope,
        req: &TaskTransitionRequest,
    ) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
        let resp = self.call_sync(DistributedRequest::TransitionTask {
            tenant: tenant.clone(),
            request: req.clone(),
        })?;
        match resp {
            DistributedResponse::TaskTransition(pair) => Ok(pair),
            _ => Err(StoreError::Backend),
        }
    }

    fn list_tasks(
        &self,
        tenant: &TenantScope,
        filter: &TaskQueryFilter,
    ) -> Result<Vec<TaskRecord>, StoreError> {
        let resp = self.call_sync(DistributedRequest::ListTasks {
            tenant: tenant.clone(),
            filter: filter.clone(),
        })?;
        match resp {
            DistributedResponse::Tasks(tasks) => Ok(tasks),
            _ => Err(StoreError::Backend),
        }
    }

    fn claim_lease(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<bool, StoreError> {
        let resp = self.call_sync(DistributedRequest::ClaimLease {
            tenant: tenant.clone(),
            task_id,
            worker_id: worker_id.to_owned(),
            now,
            expires_at,
        })?;
        match resp {
            DistributedResponse::Bool(ok) => Ok(ok),
            _ => Err(StoreError::Backend),
        }
    }

    fn list_recoverable_tasks(&self, tenant: &TenantScope) -> Result<Vec<TaskRecord>, StoreError> {
        let resp = self.call_sync(DistributedRequest::ListRecoverableTasks {
            tenant: tenant.clone(),
        })?;
        match resp {
            DistributedResponse::Tasks(tasks) => Ok(tasks),
            _ => Err(StoreError::Backend),
        }
    }

    fn expire_stale_approvals(
        &self,
        tenant: &TenantScope,
        now: Timestamp,
        approval_ttl_ms: i64,
    ) -> Result<Vec<(TaskRecord, TaskEventRecord)>, StoreError> {
        let resp = self.call_sync(DistributedRequest::ExpireStaleApprovals {
            tenant: tenant.clone(),
            now,
            approval_ttl_ms,
        })?;
        match resp {
            DistributedResponse::TransitionList(items) => Ok(items),
            _ => Err(StoreError::Backend),
        }
    }

    fn prune_terminal_tasks(
        &self,
        tenant: &TenantScope,
        now: Timestamp,
        retention_ms: i64,
    ) -> Result<usize, StoreError> {
        let resp = self.call_sync(DistributedRequest::PruneTerminalTasks {
            tenant: tenant.clone(),
            now,
            retention_ms,
        })?;
        match resp {
            DistributedResponse::Usize(count) => Ok(count),
            _ => Err(StoreError::Backend),
        }
    }

    fn checkpoint_progress(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        worker_id: &str,
        payload_json: &str,
        event_payload_json: &str,
        now: Timestamp,
    ) -> Result<(TaskRecord, TaskEventRecord), StoreError> {
        let resp = self.call_sync(DistributedRequest::CheckpointProgress {
            tenant: tenant.clone(),
            task_id,
            worker_id: worker_id.to_owned(),
            payload_json: payload_json.to_owned(),
            event_payload_json: event_payload_json.to_owned(),
            now,
        })?;
        match resp {
            DistributedResponse::TaskTransition(pair) => Ok(pair),
            _ => Err(StoreError::Backend),
        }
    }
}

impl<T: DistributedStoreTransport> IdempotencyStore for DistributedStore<T> {
    fn check_or_reserve(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        expires_at: Timestamp,
    ) -> Result<IdempotencyOutcome, StoreError> {
        let now = self.clock.now_timestamp();
        let lease_expires_at = self.compute_lease_expiry(now, expires_at)?;
        let resp = self.call_sync(DistributedRequest::IdempotencyCheckOrReserve {
            tenant: tenant.clone(),
            key: key.to_owned(),
            request_hash,
            now,
            expires_at,
            replica_id: Some(self.config.replica_id.clone()),
            lease_expires_at: Some(lease_expires_at),
        })?;
        match resp {
            DistributedResponse::IdempotencyOutcome(outcome) => Ok(outcome),
            _ => Err(StoreError::Backend),
        }
    }

    fn complete(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::IdempotencyComplete {
            tenant: tenant.clone(),
            key: key.to_owned(),
            request_hash,
            result_ref: result_ref.map(ToOwned::to_owned),
            now,
            replica_id: Some(self.config.replica_id.clone()),
        })?;
        match resp {
            DistributedResponse::Unit => Ok(()),
            _ => Err(StoreError::Backend),
        }
    }

    fn mark_failed(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::IdempotencyFail {
            tenant: tenant.clone(),
            key: key.to_owned(),
            request_hash,
            result_ref: result_ref.map(ToOwned::to_owned),
            now,
            replica_id: Some(self.config.replica_id.clone()),
        })?;
        match resp {
            DistributedResponse::Unit => Ok(()),
            _ => Err(StoreError::Backend),
        }
    }

    fn get(
        &self,
        tenant: &TenantScope,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StoreError> {
        let now = self.clock.now_timestamp();
        let resp = self.call_sync(DistributedRequest::IdempotencyGet {
            tenant: tenant.clone(),
            key: key.to_owned(),
            now,
        })?;
        match resp {
            DistributedResponse::OptionalIdempotencyRecord(rec) => Ok(rec),
            _ => Err(StoreError::Backend),
        }
    }

    fn release_in_progress(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        let resp = self.call_sync(DistributedRequest::IdempotencyRelease {
            tenant: tenant.clone(),
            key: key.to_owned(),
            request_hash,
            replica_id: Some(self.config.replica_id.clone()),
        })?;
        match resp {
            DistributedResponse::Unit => Ok(()),
            _ => Err(StoreError::Backend),
        }
    }

    fn purge_expired(&self, tenant: &TenantScope, now: Timestamp) -> Result<u64, StoreError> {
        let resp = self.call_sync(DistributedRequest::IdempotencyPurgeExpired {
            tenant: tenant.clone(),
            now,
        })?;
        match resp {
            DistributedResponse::Count(n) => Ok(n),
            _ => Err(StoreError::Backend),
        }
    }
}

impl<T: DistributedStoreTransport> AuditLog for DistributedStore<T> {
    fn append_chain(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        let resp = self.call_sync(DistributedRequest::AuditAppend {
            chain: AuditChainSelector::from(chain),
            entry: entry.clone(),
        })?;
        match resp {
            DistributedResponse::AuditRecord(rec) => Ok(rec),
            _ => Err(StoreError::Backend),
        }
    }

    fn chain_head(&self, chain: &AuditChain) -> Result<Option<(u64, [u8; 32])>, StoreError> {
        let resp = self.call_sync(DistributedRequest::AuditHead {
            chain: AuditChainSelector::from(chain),
        })?;
        match resp {
            DistributedResponse::OptionalAuditHead(head) => Ok(head),
            _ => Err(StoreError::Backend),
        }
    }

    fn verify_chain(
        &self,
        chain: &AuditChain,
        last_n: Option<u64>,
    ) -> Result<AuditVerifyReport, StoreError> {
        let resp = self.call_sync(DistributedRequest::AuditVerify {
            chain: AuditChainSelector::from(chain),
            last_n,
        })?;
        match resp {
            DistributedResponse::AuditVerify(report) => Ok(report),
            _ => Err(StoreError::Backend),
        }
    }
}
