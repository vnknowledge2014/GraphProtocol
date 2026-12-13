//! Distributed multi-replica 4-trait store backend (`INV-02`, `INV-09`, `RUN-072`, `RUN-080`, `SEC-090`).

pub mod engine;
pub mod store;
#[cfg(test)]
mod tests;
pub mod transport;

pub use engine::{ClusterStats, ClusterStatsSnapshot, InMemoryClusterEngine};
pub use store::{DEFAULT_IDEMPOTENCY_LEASE_TTL, DistributedStore, DistributedStoreConfig};
pub use transport::{
    AuditChainSelector, DistributedRequest, DistributedResponse, DistributedStoreTransport,
};
