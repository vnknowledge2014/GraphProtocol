//! Pure-Rust async transport abstraction for distributed multi-replica store state (`INV-02`, `INV-09`).
//!
//! Defines [`DistributedStoreTransport`], [`DistributedRequest`], and [`DistributedResponse`]
//! without importing any network sockets or HTTP clients so `gap-store` maintains zero outbound
//! network egress dependencies.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use gap_core::clock::Timestamp;
use gap_core::ids::{TaskId, TenantScope};
use gap_core::traits::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditChain, AuditEntry, AuditRecord, AuditVerifyReport};
use crate::error::StoreError;
use crate::idempotency::{IdempotencyOutcome, IdempotencyRecord};
use crate::tasks::{TaskEventRecord, TaskQueryFilter, TaskRecord, TaskTransitionRequest};
use crate::types::{
    BatchResult, Caller, Edge, EdgeId, GraphCounts, NewEdge, NewNode, Node, NodeId, PurgePolicy,
    PurgeReport, TraverseQuery, TraverseResult,
};

/// Serializable selector identifying a tenant or gateway-system audit chain (`SEC-090`, `INV-09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditChainSelector {
    /// Tenant-isolated chain scoped by [`TenantScope`].
    Tenant(TenantScope),
    /// Gateway-wide system chain.
    System,
}

impl AuditChainSelector {
    /// Converts into the borrowed core [`AuditChain`] enum.
    #[must_use]
    pub fn to_audit_chain(&self) -> AuditChain {
        match self {
            Self::Tenant(t) => AuditChain::Tenant(t.clone()),
            Self::System => AuditChain::System,
        }
    }
}

impl From<&AuditChain> for AuditChainSelector {
    fn from(chain: &AuditChain) -> Self {
        match chain {
            AuditChain::Tenant(t) => Self::Tenant(t.clone()),
            AuditChain::System => Self::System,
        }
    }
}

/// Typed distributed store operation covering all 4 traits (`ContextStore`, `TaskStore`,
/// `IdempotencyStore`, `AuditLog`).
#[derive(Debug, Clone)]
pub enum DistributedRequest {
    // --- ContextStore & ContextMaintenance ---
    /// Atomically insert or update a batch of context graph nodes and edges.
    PutBatch {
        tenant: TenantScope,
        writer: Caller,
        nodes: Vec<NewNode>,
        edges: Vec<NewEdge>,
        now: Timestamp,
        max_nodes_per_tenant: u64,
        max_edges_per_tenant: u64,
    },
    /// Fetch a visible node at `as_of`.
    GetNode {
        tenant: TenantScope,
        caller: Caller,
        id: NodeId,
        now: Timestamp,
        as_of: Timestamp,
    },
    /// Fetch a visible edge at `as_of`.
    GetEdge {
        tenant: TenantScope,
        caller: Caller,
        id: EdgeId,
        now: Timestamp,
        as_of: Timestamp,
    },
    /// Soft-close (tombstone) a visible node and its incident open edges.
    TombstoneNode {
        tenant: TenantScope,
        writer: Caller,
        id: NodeId,
        now: Timestamp,
    },
    /// Hard-delete a node and its incident edges.
    DeleteNode {
        tenant: TenantScope,
        writer: Caller,
        id: NodeId,
        now: Timestamp,
    },
    /// Traverse visible graph neighborhoods within caller scope and resource caps.
    Traverse {
        tenant: TenantScope,
        caller: Caller,
        query: TraverseQuery,
        now: Timestamp,
    },
    /// Full-text search across visible node labels and summaries.
    SearchNodes {
        tenant: TenantScope,
        caller: Caller,
        query: String,
        limit: u32,
        now: Timestamp,
        as_of: Timestamp,
    },
    /// Count visible nodes and edges at `as_of`.
    Counts {
        tenant: TenantScope,
        caller: Caller,
        now: Timestamp,
        as_of: Timestamp,
    },
    /// Close all open `Task`-scoped nodes and incident edges associated with `task_id`.
    TombstoneTaskNodes {
        tenant: TenantScope,
        task_id: TaskId,
        now: Timestamp,
    },
    /// Purge expired `Ephemeral` and retention-expired tombstoned `Task` nodes.
    PurgeExpired { policy: PurgePolicy, now: Timestamp },

    // --- TaskStore ---
    /// Create a new durable task record and its initial event.
    PutTask {
        tenant: TenantScope,
        record: TaskRecord,
        event: TaskEventRecord,
    },
    /// Look up a durable task record by `TaskId`.
    GetTask {
        tenant: TenantScope,
        task_id: TaskId,
    },
    /// Stream task events starting at `from_seq`.
    EventsFrom {
        tenant: TenantScope,
        task_id: TaskId,
        from_seq: u64,
    },
    /// Renew an active `Working` lease held by `worker_id`.
    RenewLease {
        tenant: TenantScope,
        task_id: TaskId,
        worker_id: String,
        expires_at: Timestamp,
    },
    /// CAS transition a task to `to_status` and append an ordered event.
    TransitionTask {
        tenant: TenantScope,
        request: TaskTransitionRequest,
    },
    /// List tasks within a tenant matching `filter`.
    ListTasks {
        tenant: TenantScope,
        filter: TaskQueryFilter,
    },
    /// Claim or reclaim an expired lease on a `Working` task via atomic CAS.
    ClaimLease {
        tenant: TenantScope,
        task_id: TaskId,
        worker_id: String,
        now: Timestamp,
        expires_at: Timestamp,
    },
    /// List non-terminal `Submitted`/`Working` tasks eligible for recovery.
    ListRecoverableTasks { tenant: TenantScope },
    /// Reject `InputRequired` tasks whose approval window elapsed.
    ExpireStaleApprovals {
        tenant: TenantScope,
        now: Timestamp,
        approval_ttl_ms: i64,
    },
    /// Prune terminal tasks older than `retention_ms`.
    PruneTerminalTasks {
        tenant: TenantScope,
        now: Timestamp,
        retention_ms: i64,
    },
    /// Persist a worker progress checkpoint owned by `worker_id`.
    CheckpointProgress {
        tenant: TenantScope,
        task_id: TaskId,
        worker_id: String,
        payload_json: String,
        event_payload_json: String,
        now: Timestamp,
    },

    // --- IdempotencyStore (3-state CAS + stuck-lease takeover) ---
    /// Atomically reserve, replay, reject mismatch, or reclaim an expired `InProgress` lease.
    IdempotencyCheckOrReserve {
        tenant: TenantScope,
        key: String,
        request_hash: [u8; 32],
        now: Timestamp,
        expires_at: Timestamp,
        replica_id: Option<String>,
        lease_expires_at: Option<Timestamp>,
    },
    /// Mark an active `InProgress` entry `Completed` via fenced CAS.
    IdempotencyComplete {
        tenant: TenantScope,
        key: String,
        request_hash: [u8; 32],
        result_ref: Option<String>,
        now: Timestamp,
        replica_id: Option<String>,
    },
    /// Mark an active `InProgress` entry `Failed` via fenced CAS so retries may re-reserve.
    IdempotencyFail {
        tenant: TenantScope,
        key: String,
        request_hash: [u8; 32],
        result_ref: Option<String>,
        now: Timestamp,
        replica_id: Option<String>,
    },
    /// Inspect an active (unexpired) idempotency entry.
    IdempotencyGet {
        tenant: TenantScope,
        key: String,
        now: Timestamp,
    },
    /// Release an active `InProgress` reservation held by this replica on transient abort.
    IdempotencyRelease {
        tenant: TenantScope,
        key: String,
        request_hash: [u8; 32],
        replica_id: Option<String>,
    },
    /// Purge expired idempotency rows for `tenant`.
    IdempotencyPurgeExpired { tenant: TenantScope, now: Timestamp },

    // --- AuditLog (serialized BLAKE3 hash chain) ---
    /// Append `entry` to the target audit chain with serialized monotonic sequencing.
    AuditAppend {
        chain: AuditChainSelector,
        entry: AuditEntry,
    },
    /// Read the current `(head_seq, head_hash)` of `chain`.
    AuditHead { chain: AuditChainSelector },
    /// Verify integrity of `chain` (optionally bounded to `last_n` records).
    AuditVerify {
        chain: AuditChainSelector,
        last_n: Option<u64>,
    },
    /// List ordered audit records starting from `from_seq` (`>= 1`).
    AuditList {
        chain: AuditChainSelector,
        from_seq: u64,
        limit: usize,
    },
}

/// Typed response returned by [`DistributedStoreTransport::execute`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DistributedResponse {
    /// Result from `PutBatch`.
    Batch(BatchResult),
    /// Result from `GetNode`.
    OptionalNode(Option<Node>),
    /// Result from `GetEdge`.
    OptionalEdge(Option<Edge>),
    /// Acknowledgement with no value payload.
    Unit,
    /// Result from `Traverse`.
    Traverse(TraverseResult),
    /// Result from `SearchNodes`.
    Nodes(Vec<Node>),
    /// Result from `Counts`.
    Counts(GraphCounts),
    /// Count result (`TombstoneTaskNodes` or `IdempotencyPurgeExpired`).
    Count(u64),
    /// Result from `PurgeExpired`.
    PurgeReport(PurgeReport),
    /// Result from `GetTask`.
    OptionalTask(Option<TaskRecord>),
    /// Result from `EventsFrom`.
    TaskEvents(Vec<TaskEventRecord>),
    /// Boolean result (`RenewLease` or `ClaimLease`).
    Bool(bool),
    /// Result from `TransitionTask` or `CheckpointProgress`.
    TaskTransition((TaskRecord, TaskEventRecord)),
    /// Result from `ListTasks` or `ListRecoverableTasks`.
    Tasks(Vec<TaskRecord>),
    /// Result from `ExpireStaleApprovals`.
    TransitionList(Vec<(TaskRecord, TaskEventRecord)>),
    /// Count result (`PruneTerminalTasks`).
    Usize(usize),
    /// Result from `IdempotencyCheckOrReserve`.
    IdempotencyOutcome(IdempotencyOutcome),
    /// Result from `IdempotencyGet`.
    OptionalIdempotencyRecord(Option<IdempotencyRecord>),
    /// Result from `AuditAppend`.
    AuditRecord(AuditRecord),
    /// Result from `AuditHead`.
    OptionalAuditHead(Option<(u64, [u8; 32])>),
    /// Result from `AuditVerify`.
    AuditVerify(AuditVerifyReport),
    /// Result from `AuditList`.
    AuditRecords(Vec<AuditRecord>),
}

/// Pure-Rust asynchronous transport interface for distributed `gap-store` execution.
///
/// Implementations may bridge over cluster consensus, NATS/gRPC replication channels, or an
/// in-memory multi-replica engine ([`crate::distributed::InMemoryClusterEngine`]) without adding
/// raw network clients to `gap-store`.
pub trait DistributedStoreTransport: Send + Sync {
    /// Executes one atomic distributed store operation and returns its typed response.
    fn execute<'a>(
        &'a self,
        request: DistributedRequest,
    ) -> BoxFuture<'a, Result<DistributedResponse, StoreError>>;
}

impl<T: DistributedStoreTransport + ?Sized> DistributedStoreTransport for Arc<T> {
    fn execute<'a>(
        &'a self,
        request: DistributedRequest,
    ) -> BoxFuture<'a, Result<DistributedResponse, StoreError>> {
        (**self).execute(request)
    }
}

struct ThreadWaker {
    thread: Thread,
}

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

/// Drives an async store future to completion on the calling thread without panicking.
///
/// `DistributedStoreTransport` implementations that complete immediately (e.g.
/// `InMemoryClusterEngine`) finish on the first poll with zero thread parking.
pub(crate) fn block_on_store_future<F: Future>(fut: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = pin!(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}
