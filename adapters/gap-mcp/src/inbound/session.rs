//! Bounded legacy `2025-11-25` HTTP session liveness store partitioned per `(tenant, principal)`
//! with CSPRNG session tokens (`CMP-001`, `INV-01`, `INV-02`, `INV-09`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use gap_sec::crypto::{ct_eq, hex_encode};
use tokio::time::Instant;

#[derive(Debug, Clone, Copy)]
struct SessionEntry {
    last_seen: Instant,
}

#[derive(Debug, Default)]
struct TenantSessionBucket {
    order: VecDeque<String>,
    entries: HashMap<String, SessionEntry>,
}

#[derive(Debug, Default)]
struct SessionInner {
    buckets: HashMap<(String, String), TenantSessionBucket>,
}

/// Bounded legacy session store holding only session IDs and last-seen timestamps partitioned by
/// `(TenantId, PrincipalId)` (`INV-01`, `INV-09`).
///
/// Never holds any request context, principal credentials, or snapshot reference.
/// Locks are short, synchronous, and never held across `.await` (`INV-02`).
#[derive(Debug)]
pub(crate) struct SessionStore {
    max_sessions_per_partition: usize,
    idle_ttl: Duration,
    inner: Mutex<SessionInner>,
}

impl SessionStore {
    /// Creates a bounded per-`(tenant, principal)` session store with capacity
    /// `max_sessions_per_partition` and idle timeout `idle_ttl`.
    pub(crate) fn new(max_sessions_per_partition: usize, idle_ttl: Duration) -> Self {
        Self {
            max_sessions_per_partition: max_sessions_per_partition.max(1),
            idle_ttl,
            inner: Mutex::new(SessionInner::default()),
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SessionInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn purge_bucket(bucket: &mut TenantSessionBucket, now: Instant, idle_ttl: Duration) {
        bucket
            .entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) < idle_ttl);
        bucket.order.retain(|id| bucket.entries.contains_key(id));
    }

    fn find_matching_key(bucket: &TenantSessionBucket, candidate: &str) -> Option<String> {
        let cand = candidate.as_bytes();
        let mut matched = None;
        for key in bucket.entries.keys() {
            if ct_eq(key.as_bytes(), cand) {
                matched = Some(key.clone());
            }
        }
        matched
    }

    /// Mints a new CSPRNG 256-bit hex session token scoped strictly to `(tenant, principal)`,
    /// evicting expired entries first and then the oldest live session inside that partition only.
    pub(crate) fn mint(&self, tenant: &str, principal: &str) -> String {
        let now = Instant::now();
        let mut guard = self.lock_inner();
        let key = (tenant.to_owned(), principal.to_owned());
        let bucket = guard.buckets.entry(key).or_default();
        Self::purge_bucket(bucket, now, self.idle_ttl);

        while bucket.entries.len() >= self.max_sessions_per_partition {
            let Some(oldest) = bucket.order.pop_front() else {
                bucket.entries.clear();
                break;
            };
            bucket.entries.remove(&oldest);
        }

        let id = hex_encode(&gap_core::csprng_bytes_32());
        bucket
            .entries
            .insert(id.clone(), SessionEntry { last_seen: now });
        bucket.order.push_back(id.clone());
        id
    }

    /// Refreshes `last_seen` if `id` is active in `(tenant, principal)` within `idle_ttl`.
    pub(crate) fn touch(&self, tenant: &str, principal: &str, id: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.lock_inner();
        let key = (tenant.to_owned(), principal.to_owned());
        let Some(bucket) = guard.buckets.get_mut(&key) else {
            return false;
        };
        Self::purge_bucket(bucket, now, self.idle_ttl);
        let Some(matched) = Self::find_matching_key(bucket, id) else {
            if bucket.entries.is_empty() {
                guard.buckets.remove(&key);
            }
            return false;
        };
        if let Some(entry) = bucket.entries.get_mut(&matched) {
            entry.last_seen = now;
            true
        } else {
            false
        }
    }

    /// Terminates session `id` (`DELETE /mcp`) within `(tenant, principal)` only, returning
    /// `true` iff `id` was an active session owned by that caller.
    pub(crate) fn remove(&self, tenant: &str, principal: &str, id: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.lock_inner();
        let key = (tenant.to_owned(), principal.to_owned());
        let Some(bucket) = guard.buckets.get_mut(&key) else {
            return false;
        };
        Self::purge_bucket(bucket, now, self.idle_ttl);
        let Some(matched) = Self::find_matching_key(bucket, id) else {
            if bucket.entries.is_empty() {
                guard.buckets.remove(&key);
            }
            return false;
        };
        let removed = bucket.entries.remove(&matched).is_some();
        if removed {
            bucket.order.retain(|s| s != &matched);
        }
        if bucket.entries.is_empty() {
            guard.buckets.remove(&key);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: CMP-001, INV-09
    #[test]
    fn session_store_partitions_by_tenant_and_principal_with_csprng_tokens() {
        let store = SessionStore::new(2, Duration::from_secs(60));
        let a1 = store.mint("tenant-a", "alice");
        assert_eq!(a1.len(), 64);
        assert!(a1.bytes().all(|b| b.is_ascii_hexdigit()));

        // Cross-tenant and cross-principal touch/remove must fail.
        assert!(!store.touch("tenant-b", "alice", &a1));
        assert!(!store.touch("tenant-a", "mallory", &a1));
        assert!(!store.remove("tenant-b", "alice", &a1));
        assert!(store.touch("tenant-a", "alice", &a1));

        // Exhausting tenant-b must not evict tenant-a's session.
        let _b1 = store.mint("tenant-b", "bob");
        let _b2 = store.mint("tenant-b", "bob");
        let _b3 = store.mint("tenant-b", "bob");
        assert!(store.touch("tenant-a", "alice", &a1));
    }
}
