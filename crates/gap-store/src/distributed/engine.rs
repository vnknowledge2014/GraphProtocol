//! Shared multi-replica cluster engine for deterministic distributed store testing & simulation.
//!
//! [`InMemoryClusterEngine`] backs multiple [`crate::distributed::DistributedStore`] gateway
//! replicas with a single atomic transactional core protected by a synchronous `RwLock` (never
//! held across `.await`, `INV-02`), tracking cluster-wide CAS conflicts, idempotency deduplication
//! hits, stuck-lease takeovers, task lease reclaims, and serialized audit appends.

use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::traits::BoxFuture;

use crate::audit::canonical::chain_storage_key;
use crate::distributed::transport::{
    DistributedRequest, DistributedResponse, DistributedStoreTransport,
};
use crate::error::StoreError;
use crate::idempotency::IdempotencyOutcome;
use crate::state_model::{
    CoreState, audit_append_on_state, audit_head_on_state, audit_list_on_state,
    audit_verify_on_state, checkpoint_progress_on_state, claim_lease_on_state, counts_on_state,
    delete_node_on_state, events_from_on_state, expire_stale_approvals_on_state, get_edge_on_state,
    get_node_on_state, get_task_on_state, idempotency_check_or_reserve_on_state,
    idempotency_complete_on_state, idempotency_fail_on_state, idempotency_get_on_state,
    idempotency_purge_expired_on_state, idempotency_release_on_state,
    list_recoverable_tasks_on_state, list_tasks_on_state, mint_uuid_v7_with_seq,
    prune_terminal_tasks_on_state, purge_expired_on_state, put_batch_on_state, put_task_on_state,
    renew_lease_on_state, search_nodes_on_state, tombstone_node_on_state,
    tombstone_task_nodes_on_state, transition_task_on_state,
};
use crate::types::timestamp_to_micros;

/// Atomic observability counters recorded by [`InMemoryClusterEngine`].
#[derive(Debug, Default)]
pub struct ClusterStats {
    total_ops: AtomicU64,
    cas_conflicts: AtomicU64,
    idempotency_dedup_hits: AtomicU64,
    idempotency_lease_takeovers: AtomicU64,
    task_lease_reclaims: AtomicU64,
    audit_appends: AtomicU64,
}

/// Snapshot of [`ClusterStats`] counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClusterStatsSnapshot {
    /// Total operations executed across all replicas.
    pub total_ops: u64,
    /// Number of operations rejected due to CAS / state / lease conflict.
    pub cas_conflicts: u64,
    /// Number of idempotency `Replay`, `InProgress`, or payload-mismatch `Conflict` deduplications.
    pub idempotency_dedup_hits: u64,
    /// Number of stuck `InProgress` idempotency leases reclaimed after TTL expiry.
    pub idempotency_lease_takeovers: u64,
    /// Number of expired `Working` task leases reclaimed by another replica/worker.
    pub task_lease_reclaims: u64,
    /// Number of audit records appended through serialized chain ordering.
    pub audit_appends: u64,
}

impl ClusterStats {
    /// Returns a point-in-time snapshot of all atomic counters.
    #[must_use]
    pub fn snapshot(&self) -> ClusterStatsSnapshot {
        ClusterStatsSnapshot {
            total_ops: self.total_ops.load(Ordering::Relaxed),
            cas_conflicts: self.cas_conflicts.load(Ordering::Relaxed),
            idempotency_dedup_hits: self.idempotency_dedup_hits.load(Ordering::Relaxed),
            idempotency_lease_takeovers: self.idempotency_lease_takeovers.load(Ordering::Relaxed),
            task_lease_reclaims: self.task_lease_reclaims.load(Ordering::Relaxed),
            audit_appends: self.audit_appends.load(Ordering::Relaxed),
        }
    }
}

/// Shared cluster state engine simulating durable replicated coordination across N replicas.
#[derive(Debug, Default)]
pub struct InMemoryClusterEngine {
    state: RwLock<CoreState>,
    uuid_seq: AtomicU64,
    stats: ClusterStats,
}

impl InMemoryClusterEngine {
    /// Creates an empty cluster engine.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of cluster-wide CAS & deduplication telemetry counters.
    #[must_use]
    pub fn stats_snapshot(&self) -> ClusterStatsSnapshot {
        self.stats.snapshot()
    }

    fn execute_sync(&self, request: DistributedRequest) -> Result<DistributedResponse, StoreError> {
        self.stats.total_ops.fetch_add(1, Ordering::Relaxed);
        let result = match request {
            // Read-only queries take shared read lock where possible.
            DistributedRequest::GetNode {
                tenant,
                caller,
                id,
                now,
                as_of,
            } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                get_node_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    &caller,
                    &id,
                    timestamp_to_micros(now),
                    timestamp_to_micros(as_of),
                )
                .map(DistributedResponse::OptionalNode)
            }
            DistributedRequest::GetEdge {
                tenant,
                caller,
                id,
                now,
                as_of,
            } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                get_edge_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    &caller,
                    &id,
                    timestamp_to_micros(now),
                    timestamp_to_micros(as_of),
                )
                .map(DistributedResponse::OptionalEdge)
            }
            DistributedRequest::Traverse {
                tenant,
                caller,
                query,
                now,
            } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                crate::state_model::traverse_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    &caller,
                    &query,
                    timestamp_to_micros(now),
                )
                .map(DistributedResponse::Traverse)
            }
            DistributedRequest::SearchNodes {
                tenant,
                caller,
                query,
                limit,
                now,
                as_of,
            } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                search_nodes_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    &caller,
                    &query,
                    limit,
                    timestamp_to_micros(now),
                    timestamp_to_micros(as_of),
                )
                .map(DistributedResponse::Nodes)
            }
            DistributedRequest::Counts {
                tenant,
                caller,
                now,
                as_of,
            } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                counts_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    &caller,
                    timestamp_to_micros(now),
                    timestamp_to_micros(as_of),
                )
                .map(DistributedResponse::Counts)
            }
            DistributedRequest::GetTask { tenant, task_id } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                Ok(DistributedResponse::OptionalTask(get_task_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    task_id,
                )))
            }
            DistributedRequest::EventsFrom {
                tenant,
                task_id,
                from_seq,
            } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                events_from_on_state(&guard, tenant.tenant().as_str(), task_id, from_seq)
                    .map(DistributedResponse::TaskEvents)
            }
            DistributedRequest::ListTasks { tenant, filter } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                Ok(DistributedResponse::Tasks(list_tasks_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                    &filter,
                )))
            }
            DistributedRequest::ListRecoverableTasks { tenant } => {
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                Ok(DistributedResponse::Tasks(list_recoverable_tasks_on_state(
                    &guard,
                    tenant.tenant().as_str(),
                )))
            }
            DistributedRequest::AuditHead { chain } => {
                let key = chain_storage_key(&chain.to_audit_chain());
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                Ok(DistributedResponse::OptionalAuditHead(audit_head_on_state(
                    &guard, &key,
                )))
            }
            DistributedRequest::AuditVerify { chain, last_n } => {
                let key = chain_storage_key(&chain.to_audit_chain());
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                audit_verify_on_state(&guard, &key, last_n).map(DistributedResponse::AuditVerify)
            }
            DistributedRequest::AuditList {
                chain,
                from_seq,
                limit,
            } => {
                let key = chain_storage_key(&chain.to_audit_chain());
                let guard = self.state.read().map_err(|_| StoreError::Backend)?;
                audit_list_on_state(&guard, &key, from_seq, limit)
                    .map(DistributedResponse::AuditRecords)
            }
            // Write / CAS mutations serialize through the exclusive cluster state lock.
            write_req => self.execute_write_sync(write_req),
        };

        if matches!(result, Err(StoreError::Conflict)) {
            self.stats.cas_conflicts.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn execute_write_sync(
        &self,
        request: DistributedRequest,
    ) -> Result<DistributedResponse, StoreError> {
        let mut guard = self.state.write().map_err(|_| StoreError::Backend)?;
        match request {
            DistributedRequest::PutBatch {
                tenant,
                writer,
                nodes,
                edges,
                now,
                max_nodes_per_tenant,
                max_edges_per_tenant,
            } => put_batch_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                &writer,
                &nodes,
                &edges,
                timestamp_to_micros(now),
                max_nodes_per_tenant,
                max_edges_per_tenant,
                || {
                    let seq = self.uuid_seq.fetch_add(1, Ordering::Relaxed);
                    mint_uuid_v7_with_seq(now.unix_millis(), seq)
                },
            )
            .map(DistributedResponse::Batch),
            DistributedRequest::TombstoneNode {
                tenant,
                writer,
                id,
                now,
            } => tombstone_node_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                &writer,
                &id,
                timestamp_to_micros(now),
            )
            .map(|()| DistributedResponse::Unit),
            DistributedRequest::DeleteNode {
                tenant,
                writer,
                id,
                now,
            } => delete_node_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                &writer,
                &id,
                timestamp_to_micros(now),
            )
            .map(|()| DistributedResponse::Unit),
            DistributedRequest::TombstoneTaskNodes {
                tenant,
                task_id,
                now,
            } => tombstone_task_nodes_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                task_id,
                timestamp_to_micros(now),
            )
            .map(DistributedResponse::Count),
            DistributedRequest::PurgeExpired { policy, now } => {
                purge_expired_on_state(&mut guard, &policy, timestamp_to_micros(now))
                    .map(DistributedResponse::PurgeReport)
            }
            DistributedRequest::PutTask {
                tenant,
                record,
                event,
            } => put_task_on_state(&mut guard, tenant.tenant().as_str(), &record, &event)
                .map(|()| DistributedResponse::Unit),
            DistributedRequest::RenewLease {
                tenant,
                task_id,
                worker_id,
                expires_at,
            } => renew_lease_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                task_id,
                &worker_id,
                expires_at,
            )
            .map(DistributedResponse::Bool),
            DistributedRequest::TransitionTask { tenant, request } => {
                transition_task_on_state(&mut guard, tenant.tenant().as_str(), &request)
                    .map(DistributedResponse::TaskTransition)
            }
            DistributedRequest::ClaimLease {
                tenant,
                task_id,
                worker_id,
                now,
                expires_at,
            } => {
                let res = claim_lease_on_state(
                    &mut guard,
                    tenant.tenant().as_str(),
                    task_id,
                    &worker_id,
                    now,
                    expires_at,
                )?;
                if res.claimed && res.reclaimed_expired {
                    self.stats
                        .task_lease_reclaims
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(DistributedResponse::Bool(res.claimed))
            }
            DistributedRequest::ExpireStaleApprovals {
                tenant,
                now,
                approval_ttl_ms,
            } => expire_stale_approvals_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                now,
                approval_ttl_ms,
            )
            .map(DistributedResponse::TransitionList),
            DistributedRequest::PruneTerminalTasks {
                tenant,
                now,
                retention_ms,
            } => prune_terminal_tasks_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                now,
                retention_ms,
            )
            .map(DistributedResponse::Usize),
            DistributedRequest::CheckpointProgress {
                tenant,
                task_id,
                worker_id,
                payload_json,
                event_payload_json,
                now,
            } => checkpoint_progress_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                task_id,
                &worker_id,
                &payload_json,
                &event_payload_json,
                now,
            )
            .map(DistributedResponse::TaskTransition),
            DistributedRequest::IdempotencyCheckOrReserve {
                tenant,
                key,
                request_hash,
                now,
                expires_at,
                replica_id,
                lease_expires_at,
            } => {
                let res = idempotency_check_or_reserve_on_state(
                    &mut guard,
                    tenant.tenant().as_str(),
                    &key,
                    request_hash,
                    now,
                    expires_at,
                    replica_id.as_deref(),
                    lease_expires_at,
                )?;
                if res.took_over_stuck_lease {
                    self.stats
                        .idempotency_lease_takeovers
                        .fetch_add(1, Ordering::Relaxed);
                }
                if !matches!(res.outcome, IdempotencyOutcome::Reserved) {
                    self.stats
                        .idempotency_dedup_hits
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(DistributedResponse::IdempotencyOutcome(res.outcome))
            }
            DistributedRequest::IdempotencyComplete {
                tenant,
                key,
                request_hash,
                result_ref,
                now,
                replica_id,
            } => idempotency_complete_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                &key,
                request_hash,
                result_ref.as_deref(),
                now,
                replica_id.as_deref(),
            )
            .map(|()| DistributedResponse::Unit),
            DistributedRequest::IdempotencyFail {
                tenant,
                key,
                request_hash,
                result_ref,
                now,
                replica_id,
            } => idempotency_fail_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                &key,
                request_hash,
                result_ref.as_deref(),
                now,
                replica_id.as_deref(),
            )
            .map(|()| DistributedResponse::Unit),
            DistributedRequest::IdempotencyGet { tenant, key, now } => {
                idempotency_get_on_state(&mut guard, tenant.tenant().as_str(), &key, now)
                    .map(DistributedResponse::OptionalIdempotencyRecord)
            }
            DistributedRequest::IdempotencyRelease {
                tenant,
                key,
                request_hash,
                replica_id,
            } => idempotency_release_on_state(
                &mut guard,
                tenant.tenant().as_str(),
                &key,
                request_hash,
                replica_id.as_deref(),
            )
            .map(|()| DistributedResponse::Unit),
            DistributedRequest::IdempotencyPurgeExpired { tenant, now } => {
                Ok(DistributedResponse::Count(
                    idempotency_purge_expired_on_state(&mut guard, tenant.tenant().as_str(), now),
                ))
            }
            DistributedRequest::AuditAppend { chain, entry } => {
                let key = chain_storage_key(&chain.to_audit_chain());
                let rec = audit_append_on_state(&mut guard, &key, &entry)?;
                self.stats.audit_appends.fetch_add(1, Ordering::Relaxed);
                Ok(DistributedResponse::AuditRecord(rec))
            }
            _ => Err(StoreError::Invalid {
                field: "request",
                reason: "unhandled distributed store write operation",
            }),
        }
    }

    /// Test-only helper to corrupt an audit record's payload without updating its digest (`SEC-092`).
    #[cfg(test)]
    pub(crate) fn tamper_audit_action_for_test(
        &self,
        chain: &crate::audit::AuditChain,
        seq: u64,
        new_action: &str,
    ) -> Result<(), StoreError> {
        let key = chain_storage_key(chain);
        let mut guard = self.state.write().map_err(|_| StoreError::Backend)?;
        let Some(rows) = guard.audit_chains.get_mut(&key) else {
            return Err(StoreError::NotFound);
        };
        let Some(row) = rows.iter_mut().find(|r| r.seq == seq) else {
            return Err(StoreError::NotFound);
        };
        row.entry.action = new_action.to_owned();
        Ok(())
    }

    /// Test-only helper to inspect stored idempotency metadata (`owner_replica`, `lease_expires_at`).
    #[cfg(test)]
    pub(crate) fn inspect_idempotency_owner_for_test(
        &self,
        tenant: &gap_core::ids::TenantScope,
        key: &str,
    ) -> Option<String> {
        let guard = self.state.read().ok()?;
        guard
            .idempotency_by_tenant
            .get(tenant.tenant().as_str())
            .and_then(|m| m.get(key))
            .and_then(|e| e.owner_replica.clone())
    }
}

impl DistributedStoreTransport for InMemoryClusterEngine {
    fn execute<'a>(
        &'a self,
        request: DistributedRequest,
    ) -> BoxFuture<'a, Result<DistributedResponse, StoreError>> {
        // Complete synchronously and drop any RwLock guard BEFORE creating the async BoxFuture
        // so no lock guard ever lives across `.await` (INV-02).
        let result = self.execute_sync(request);
        Box::pin(async move { result })
    }
}
