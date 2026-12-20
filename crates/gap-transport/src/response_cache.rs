//! Authorization-safe GraphQL response cache (`INV-01`, `INV-02`, `INV-04`, `INV-09`).
//!
//! Disabled by default (`ResponseCacheConfig::enabled == false`). When enabled, caches ONLY
//! clean read-only [`OpKind::Query`] responses and shards keys by tenant, snapshot generation,
//! Cedar policy version, principal visibility digest, canonical operation digest, canonical JCS
//! variables digest, and transport origin.
//!
//! Never caches mutations, errors, partial responses, `T2`/tainted responses, signed execution
//! receipts, or payloads exceeding `max_entry_bytes`. Tracks touched branches so mutations
//! cleanly invalidate affected cached entries and fence concurrent in-flight reads from storing
//! stale results.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use gap_core::config::OperationMode;
use gap_core::ids::{BranchId, TenantId};
use gap_core::snapshot::{OpKind, TrustTier};
use gap_exec::ExecResponse;
use moka::sync::Cache;
use serde::{Deserialize, Serialize};

use crate::config::ConfigValidationError;

/// Default maximum entry count in [`ResponseCache`] (`4,096`).
pub const DEFAULT_RESPONSE_CACHE_MAX_ENTRIES: u64 = 4_096;

/// Default maximum serialized JSON byte size for a single cached response (`1 MiB`).
pub const DEFAULT_RESPONSE_CACHE_MAX_ENTRY_BYTES: usize = 1_048_576;

/// Default total byte weight budget for [`ResponseCache`] (`64 MiB`).
pub const DEFAULT_RESPONSE_CACHE_MAX_WEIGHT_BYTES: u64 = 64 * 1024 * 1024;

/// Default time-to-live for cached responses (`60 s`).
pub const DEFAULT_RESPONSE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Cache lookup outcome recorded in `gap_response_cache_total` (`hit` or `miss`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCacheStatus {
    /// Entry found with matching key and un-invalidated branch epochs.
    Hit,
    /// Cache disabled, entry absent, expired, or invalidated.
    Miss,
}

/// Configuration for the opt-in GraphQL [`ResponseCache`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseCacheConfig {
    /// Opt-in flag (`false` by default; fail-safe bypass when disabled).
    pub enabled: bool,
    /// Maximum cached entry count before TinyLFU eviction (`> 0` when enabled).
    pub max_entries: u64,
    /// Maximum serialized JSON byte size for any single cached response (`> 0` when enabled).
    pub max_entry_bytes: usize,
    /// Maximum aggregate byte weight retained by Moka (`> 0` when enabled).
    pub max_weight_bytes: u64,
    /// Time-to-live after insertion (`> 0` when enabled).
    pub ttl: Duration,
}

impl Default for ResponseCacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: DEFAULT_RESPONSE_CACHE_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_RESPONSE_CACHE_MAX_ENTRY_BYTES,
            max_weight_bytes: DEFAULT_RESPONSE_CACHE_MAX_WEIGHT_BYTES,
            ttl: DEFAULT_RESPONSE_CACHE_TTL,
        }
    }
}

impl ResponseCacheConfig {
    /// Returns an enabled configuration using default entry/weight/TTL limits.
    #[must_use]
    pub fn enabled_default() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Validates configuration invariants when `enabled == true`.
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_entries == 0 {
            return Err(ConfigValidationError {
                field: "response_cache.max_entries",
                reason: "must be positive when response cache is enabled".to_owned(),
            });
        }
        if self.max_entry_bytes == 0 {
            return Err(ConfigValidationError {
                field: "response_cache.max_entry_bytes",
                reason: "must be positive when response cache is enabled".to_owned(),
            });
        }
        if self.max_weight_bytes == 0 {
            return Err(ConfigValidationError {
                field: "response_cache.max_weight_bytes",
                reason: "must be positive when response cache is enabled".to_owned(),
            });
        }
        if self.ttl.is_zero() {
            return Err(ConfigValidationError {
                field: "response_cache.ttl",
                reason: "must be greater than zero when response cache is enabled".to_owned(),
            });
        }
        Ok(())
    }
}

/// Deterministic authorization-scoped composite key for [`ResponseCache`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResponseCacheKey {
    /// Authenticated caller tenant (`INV-09`).
    pub tenant: TenantId,
    /// Pinned supergraph snapshot generation (`INV-01`).
    pub snapshot_gen: u64,
    /// Compiled Cedar policy version (`INV-04`).
    pub policy_version: u64,
    /// BLAKE3 digest of caller identity, scopes, attributes, delegation, and Cedar visibility.
    pub principal_visibility_hash: [u8; 32],
    /// BLAKE3 digest of operation identity/document, directives, and formatting paths.
    pub operation_hash: [u8; 32],
    /// BLAKE3 digest of RFC-8785 canonical JSON variables.
    pub canonical_variables_hash: [u8; 32],
    /// Transport/media origin selector (`graphql-response+json`, `application/json`, etc.).
    pub transport_origin: String,
}

/// Execution safety metadata checked before committing any response to [`ResponseCache`].
#[derive(Debug, Clone)]
pub struct ResponseCacheEntryMeta {
    /// GraphQL operation kind (`OpKind::Query` is the only cacheable kind).
    pub op_kind: OpKind,
    /// Branch identifiers touched while executing this query (tracked for `invalidate_branch`).
    pub branches: BTreeSet<BranchId>,
    /// Trust tiers of branches touched while executing this query (`T2` is never cached).
    pub branch_trust_tiers: Vec<TrustTier>,
    /// True if taint tracking or dataflow classification flagged this request/response.
    pub tainted: bool,
    /// True if an `ExecutionReceipt` was requested (receipts are per-request & signed).
    pub request_receipt: bool,
    /// Optional explicit serialized byte length override (measured automatically when `None`).
    pub byte_len: Option<usize>,
}

impl Default for ResponseCacheEntryMeta {
    fn default() -> Self {
        Self {
            op_kind: OpKind::Query,
            branches: BTreeSet::new(),
            branch_trust_tiers: Vec::new(),
            tainted: false,
            request_receipt: false,
            byte_len: None,
        }
    }
}

/// Pre-execution branch epoch snapshot used to detect concurrent mutations during query execution.
#[derive(Debug, Clone, Default)]
pub struct BranchEpochSnapshot {
    tenant: Option<TenantId>,
    epochs: BTreeMap<BranchId, u64>,
    fallback_epoch: u64,
}

/// Pre-parse fast-path cache key bypassing AST parsing & Cedar entity reconstruction (`RUN-108`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseFastPathKey {
    /// Authenticated caller tenant (`INV-09`).
    pub tenant: TenantId,
    /// Pinned supergraph snapshot generation (`INV-01`).
    pub snapshot_gen: u64,
    /// Compiled Cedar policy version (`INV-04`).
    pub policy_version: u64,
    /// Digest of pre-execution caller identity, scopes, attributes, delegation & origin.
    pub caller_pre_vis_hash: [u8; 32],
    /// Digest of raw GraphQL query document text or persisted query id (`pq:<id>`).
    pub doc_blake3: [u8; 32],
    /// Requested GraphQL operation name.
    pub operation_name: Option<String>,
    /// BLAKE3 digest of canonicalized incoming GraphQL variables JSON.
    pub canonical_variables_hash: [u8; 32],
    /// Whether caller requested `extensions.gap.includeTokensEstimate`.
    pub ext_tokens_estimate: bool,
    /// Transport/media origin label (`http:graphql`, `ipc:unix`, etc.).
    pub transport_origin: String,
    /// Effective [`OperationMode`] (`Open`, `Hybrid`, `RegisteredOnly`).
    pub operation_mode: OperationMode,
    /// Whether resolved via registered persisted query (`pq:<id>`).
    pub is_registered: bool,
}

/// Cached entry served by the pre-parse fast path (`RUN-108`).
#[derive(Debug, Clone)]
pub struct PreParseCachedEntry {
    /// Clean executed read-only response (`Arc` for zero-copy in-process engine hits).
    pub response: Arc<ExecResponse>,
    /// Pre-serialized wire JSON bytes (after `@format` and redaction) for O(1) wire hits.
    pub wire_bytes: Bytes,
    /// Effective `include_tokens_estimate` flag.
    pub include_tokens_estimate: bool,
    /// Planned query cost charged to [`crate::gateway::AdmissionGuard`] on fast-path hit.
    pub planned_cost: u64,
    /// Whether this operation read `@pii` / sensitive data for monotonic Rule-of-Two session risk.
    pub accesses_sensitive: bool,
    /// Optional preserved runtime attribution for task-step VC receipts (`REC-001`).
    pub runtime_attribution: Option<crate::m8_runtime::RuntimeExecAttribution>,
    /// Touched branches for invalidation tracking.
    pub branches: BTreeSet<BranchId>,
    /// Branch mutation epochs captured when caching.
    pub branch_epochs: BTreeMap<BranchId, u64>,
    /// Serialized payload byte weight.
    pub byte_len: usize,
}

#[derive(Debug, Clone)]
struct CachedResponse {
    response: Arc<ExecResponse>,
    wire_bytes: Option<Bytes>,
    branches: BTreeSet<BranchId>,
    branch_epochs: BTreeMap<BranchId, u64>,
    byte_len: usize,
}

/// Atomic statistics snapshot for [`ResponseCache`] observability & tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResponseCacheStats {
    /// Number of cache hits.
    pub hits: u64,
    /// Number of cache misses.
    pub misses: u64,
    /// Number of responses stored.
    pub inserts: u64,
    /// Number of entries invalidated via `invalidate_branch`.
    pub invalidations: u64,
    /// Number of candidate responses rejected for safety/policy rules (mutation, error, T2, size, etc.).
    pub skipped_uncacheable: u64,
}

type BranchIndexMap = Arc<RwLock<HashMap<(TenantId, BranchId), BTreeSet<Arc<ResponseCacheKey>>>>>;
type FastPathBranchIndexMap =
    Arc<RwLock<HashMap<(TenantId, BranchId), BTreeSet<Arc<PreParseFastPathKey>>>>>;
type TenantQueueMap<K> = Mutex<HashMap<TenantId, VecDeque<Arc<K>>>>;
type BranchEpochMapData = HashMap<(TenantId, BranchId), Arc<AtomicU64>>;

fn record_and_evict_for_cap<K>(
    queues: &TenantQueueMap<K>,
    tenant: TenantId,
    new_key: Arc<K>,
    max_entries: u64,
    cache: &Cache<Arc<K>, impl Clone + Send + Sync + 'static>,
) where
    K: Eq + std::hash::Hash + Send + Sync + 'static,
{
    let cap = usize::try_from(max_entries).unwrap_or(usize::MAX).max(1);
    let mut to_evict = Vec::new();
    if let Ok(mut map) = queues.lock() {
        let mut total: usize = map.values().map(VecDeque::len).sum();
        while total >= cap {
            // Evict oldest entry from the tenant holding the largest queue (fair per-tenant quota).
            let victim_tenant = map
                .iter()
                .max_by_key(|(_, q)| q.len())
                .map(|(t, _)| t.clone());
            let Some(vt) = victim_tenant else {
                break;
            };
            let mut empty = false;
            if let Some(q) = map.get_mut(&vt) {
                if let Some(old_key) = q.pop_front() {
                    to_evict.push(old_key);
                    total = total.saturating_sub(1);
                }
                empty = q.is_empty();
            }
            if empty {
                map.remove(&vt);
            }
        }
        map.entry(tenant).or_default().push_back(new_key);
    }
    for old_key in to_evict {
        cache.invalidate(&old_key);
    }
}

/// Bounded, branch-tracked, authorization-safe GraphQL [`ResponseCache`].
pub struct ResponseCache {
    config: ResponseCacheConfig,
    cache: Option<Cache<Arc<ResponseCacheKey>, CachedResponse>>,
    fast_path: Option<Cache<Arc<PreParseFastPathKey>, PreParseCachedEntry>>,
    branch_index: BranchIndexMap,
    fast_path_branch_index: FastPathBranchIndexMap,
    response_tenant_queues: TenantQueueMap<ResponseCacheKey>,
    fast_path_tenant_queues: TenantQueueMap<PreParseFastPathKey>,
    branch_epochs: Arc<ArcSwap<BranchEpochMapData>>,
    epoch_write_mu: Mutex<()>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    invalidations: AtomicU64,
    skipped_uncacheable: AtomicU64,
}

impl std::fmt::Debug for ResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseCache")
            .field("enabled", &self.config.enabled)
            .field("entry_count", &self.entry_count())
            .field("max_entries", &self.config.max_entries)
            .field("max_entry_bytes", &self.config.max_entry_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ResponseCache {
    /// Returns a disabled (zero-allocation, no-op) [`ResponseCache`].
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            config: ResponseCacheConfig::default(),
            cache: None,
            fast_path: None,
            branch_index: Arc::new(RwLock::new(HashMap::new())),
            fast_path_branch_index: Arc::new(RwLock::new(HashMap::new())),
            response_tenant_queues: Mutex::new(HashMap::new()),
            fast_path_tenant_queues: Mutex::new(HashMap::new()),
            branch_epochs: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            epoch_write_mu: Mutex::new(()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            skipped_uncacheable: AtomicU64::new(0),
        }
    }

    /// Validates `config` and builds a bounded Moka-backed [`ResponseCache`].
    pub fn try_new(config: ResponseCacheConfig) -> Result<Self, ConfigValidationError> {
        config.validate()?;
        if !config.enabled {
            return Ok(Self {
                config,
                ..Self::disabled()
            });
        }

        let branch_index: BranchIndexMap = Arc::new(RwLock::new(HashMap::new()));
        let idx_for_evict = Arc::clone(&branch_index);

        let cache = Cache::builder()
            .max_capacity(config.max_weight_bytes.max(config.max_entries))
            .weigher(|_k: &Arc<ResponseCacheKey>, v: &CachedResponse| {
                u32::try_from(v.byte_len).unwrap_or(u32::MAX).max(1)
            })
            .time_to_live(config.ttl)
            .eviction_listener(move |key, val: CachedResponse, _cause| {
                if let Ok(mut map) = idx_for_evict.write() {
                    let key_ref: &Arc<ResponseCacheKey> = key.as_ref();
                    for bid in &val.branches {
                        let bkey = (key_ref.tenant.clone(), bid.clone());
                        if let Some(set) = map.get_mut(&bkey) {
                            set.remove(key_ref);
                            if set.is_empty() {
                                map.remove(&bkey);
                            }
                        }
                    }
                }
            })
            .build();

        let fast_path_branch_index: FastPathBranchIndexMap = Arc::new(RwLock::new(HashMap::new()));
        let fp_idx_for_evict = Arc::clone(&fast_path_branch_index);
        let fast_path = Cache::builder()
            .max_capacity(config.max_weight_bytes.max(config.max_entries))
            .weigher(|_k: &Arc<PreParseFastPathKey>, v: &PreParseCachedEntry| {
                u32::try_from(v.byte_len).unwrap_or(u32::MAX).max(1)
            })
            .time_to_live(config.ttl)
            .eviction_listener(move |key, val: PreParseCachedEntry, _cause| {
                if let Ok(mut map) = fp_idx_for_evict.write() {
                    let key_ref: &Arc<PreParseFastPathKey> = key.as_ref();
                    for bid in &val.branches {
                        let bkey = (key_ref.tenant.clone(), bid.clone());
                        if let Some(set) = map.get_mut(&bkey) {
                            set.remove(key_ref);
                            if set.is_empty() {
                                map.remove(&bkey);
                            }
                        }
                    }
                }
            })
            .build();

        Ok(Self {
            config,
            cache: Some(cache),
            fast_path: Some(fast_path),
            branch_index,
            fast_path_branch_index,
            response_tenant_queues: Mutex::new(HashMap::new()),
            fast_path_tenant_queues: Mutex::new(HashMap::new()),
            branch_epochs: Arc::new(ArcSwap::from_pointee(HashMap::new())),
            epoch_write_mu: Mutex::new(()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            skipped_uncacheable: AtomicU64::new(0),
        })
    }

    /// Builds a [`ResponseCache`] after validating `config`, returning disabled cache if invalid
    /// (prefer [`Self::try_new`] when surfacing config errors).
    #[must_use]
    pub fn new(config: ResponseCacheConfig) -> Self {
        Self::try_new(config).unwrap_or_else(|_| Self::disabled())
    }

    /// Returns `true` iff response caching is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns active [`ResponseCacheConfig`].
    #[must_use]
    pub const fn config(&self) -> &ResponseCacheConfig {
        &self.config
    }

    /// Approximate number of retained entries in Moka (`0` when disabled).
    #[must_use]
    pub fn entry_count(&self) -> u64 {
        self.cache.as_ref().map_or(0, Cache::entry_count)
    }

    /// Returns a snapshot of hit/miss/insert/invalidation counters.
    #[must_use]
    pub fn stats(&self) -> ResponseCacheStats {
        ResponseCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
            skipped_uncacheable: self.skipped_uncacheable.load(Ordering::Relaxed),
        }
    }

    /// Captures pre-execution epoch counters for candidate `branches` in `tenant` before running a query.
    #[must_use]
    pub fn capture_branch_epochs<'a, I>(
        &self,
        tenant: &TenantId,
        branches: I,
    ) -> BranchEpochSnapshot
    where
        I: IntoIterator<Item = &'a BranchId>,
    {
        if !self.config.enabled {
            return BranchEpochSnapshot::default();
        }
        let mut epochs = BTreeMap::new();
        for bid in branches {
            epochs.insert(bid.clone(), self.current_branch_epoch(tenant, bid));
        }
        BranchEpochSnapshot {
            tenant: Some(tenant.clone()),
            epochs,
            fallback_epoch: 0,
        }
    }

    /// Looks up a cached read-only GraphQL response if caching is enabled and no referenced branch
    /// was invalidated after insertion.
    pub fn get(&self, key: &ResponseCacheKey) -> Option<ExecResponse> {
        self.get_with_wire(key).map(|(resp, _)| (*resp).clone())
    }

    /// Looks up a cached response along with optional pre-serialized wire JSON `Bytes` (`RUN-108`).
    pub fn get_with_wire(
        &self,
        key: &ResponseCacheKey,
    ) -> Option<(Arc<ExecResponse>, Option<Bytes>)> {
        let cache = self.cache.as_ref()?;
        if !self.config.enabled {
            return None;
        }
        let lookup_key = Arc::new(key.clone());
        let Some(entry) = cache.get(&lookup_key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        for (bid, cached_epoch) in &entry.branch_epochs {
            if self.current_branch_epoch(&key.tenant, bid) != *cached_epoch {
                cache.invalidate(&lookup_key);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        self.hits.fetch_add(1, Ordering::Relaxed);
        Some((entry.response, entry.wire_bytes))
    }

    /// Wait-free read-path lookup for pre-parse fast-path hits (`RUN-108`, `INV-02`).
    pub fn get_fast_path(&self, key: &PreParseFastPathKey) -> Option<PreParseCachedEntry> {
        let cache = self.fast_path.as_ref()?;
        if !self.config.enabled {
            return None;
        }
        let lookup_key = Arc::new(key.clone());
        let Some(entry) = cache.get(&lookup_key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        for (bid, cached_epoch) in &entry.branch_epochs {
            if self.current_branch_epoch(&key.tenant, bid) != *cached_epoch {
                cache.invalidate(&lookup_key);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(entry)
    }

    fn validate_cacheable_and_collect_epochs(
        &self,
        tenant: &TenantId,
        response: &ExecResponse,
        meta: &ResponseCacheEntryMeta,
        pre_exec_epochs: Option<&BranchEpochSnapshot>,
        override_bytes: Option<usize>,
    ) -> Option<(usize, BTreeSet<BranchId>, BTreeMap<BranchId, u64>)> {
        if meta.op_kind != OpKind::Query
            || meta.tainted
            || meta.request_receipt
            || !response.errors.is_empty()
            || response.extensions.partial
            || response.data.is_none()
            || response.extensions.receipt.is_some()
        {
            self.skipped_uncacheable.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        if meta.branch_trust_tiers.contains(&TrustTier::T2)
            || response
                .extensions
                .provenance
                .iter()
                .any(|p| p.trust == "T2")
        {
            self.skipped_uncacheable.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let measured_bytes = match override_bytes.or(meta.byte_len) {
            Some(len) => len,
            None => serde_json::to_vec(response).map_or(usize::MAX, |v| v.len()),
        };
        if measured_bytes == 0 || measured_bytes > self.config.max_entry_bytes {
            self.skipped_uncacheable.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let mut branches = meta.branches.clone();
        for prov in &response.extensions.provenance {
            if let Ok(bid) = BranchId::new(&prov.branch) {
                branches.insert(bid);
            }
        }

        let mut branch_epochs = BTreeMap::new();
        for bid in &branches {
            let current = self.current_branch_epoch(tenant, bid);
            if let Some(pre) = pre_exec_epochs
                && pre.tenant.as_ref() == Some(tenant)
            {
                let expected = pre.epochs.get(bid).copied().unwrap_or(pre.fallback_epoch);
                if current != expected {
                    self.skipped_uncacheable.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
            branch_epochs.insert(bid.clone(), current);
        }

        Some((measured_bytes, branches, branch_epochs))
    }

    /// Inserts `response` under `key` iff ALL safety & authorization guards pass:
    /// - caching enabled
    /// - `meta.op_kind == OpKind::Query` (never mutations/subscriptions)
    /// - `!meta.tainted && !meta.request_receipt`
    /// - `response.errors.is_empty() && !response.extensions.partial && response.data.is_some()`
    /// - `response.extensions.receipt.is_none()`
    /// - zero `TrustTier::T2` branches (`meta.branch_trust_tiers` or `response.extensions.provenance`)
    /// - measured response byte size `<= config.max_entry_bytes`
    /// - none of the touched branches were invalidated between `pre_exec_epochs` and now
    pub fn insert_if_cacheable(
        &self,
        key: ResponseCacheKey,
        response: &ExecResponse,
        meta: &ResponseCacheEntryMeta,
        pre_exec_epochs: Option<&BranchEpochSnapshot>,
    ) -> bool {
        self.insert_if_cacheable_with_wire(key, response, None, meta, pre_exec_epochs)
    }

    /// Inserts `response` alongside optional pre-serialized wire JSON `Bytes` (`RUN-108`).
    pub fn insert_if_cacheable_with_wire(
        &self,
        key: ResponseCacheKey,
        response: &ExecResponse,
        wire_bytes: Option<Bytes>,
        meta: &ResponseCacheEntryMeta,
        pre_exec_epochs: Option<&BranchEpochSnapshot>,
    ) -> bool {
        let Some(ref cache) = self.cache else {
            return false;
        };
        if !self.config.enabled {
            return false;
        }

        let override_len = wire_bytes.as_ref().map(Bytes::len);
        let Some((measured_bytes, branches, branch_epochs)) = self
            .validate_cacheable_and_collect_epochs(
                &key.tenant,
                response,
                meta,
                pre_exec_epochs,
                override_len,
            )
        else {
            return false;
        };

        let key_arc = Arc::new(key);
        record_and_evict_for_cap(
            &self.response_tenant_queues,
            key_arc.tenant.clone(),
            Arc::clone(&key_arc),
            self.config.max_entries,
            cache,
        );
        if let Ok(mut idx) = self.branch_index.write() {
            for bid in &branches {
                idx.entry((key_arc.tenant.clone(), bid.clone()))
                    .or_default()
                    .insert(Arc::clone(&key_arc));
            }
        }

        cache.insert(
            key_arc,
            CachedResponse {
                response: Arc::new(response.clone()),
                wire_bytes,
                branches,
                branch_epochs,
                byte_len: measured_bytes,
            },
        );
        self.inserts.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Inserts a pre-serialized clean read response into the pre-parse fast path (`RUN-108`).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_fast_path_if_cacheable(
        &self,
        key: PreParseFastPathKey,
        response: &ExecResponse,
        wire_bytes: Bytes,
        include_tokens_estimate: bool,
        planned_cost: u64,
        accesses_sensitive: bool,
        runtime_attribution: Option<crate::m8_runtime::RuntimeExecAttribution>,
        meta: &ResponseCacheEntryMeta,
        pre_exec_epochs: Option<&BranchEpochSnapshot>,
    ) -> bool {
        let Some(ref cache) = self.fast_path else {
            return false;
        };
        if !self.config.enabled || wire_bytes.is_empty() {
            return false;
        }

        let Some((measured_bytes, branches, branch_epochs)) = self
            .validate_cacheable_and_collect_epochs(
                &key.tenant,
                response,
                meta,
                pre_exec_epochs,
                Some(wire_bytes.len()),
            )
        else {
            return false;
        };

        let key_arc = Arc::new(key);
        record_and_evict_for_cap(
            &self.fast_path_tenant_queues,
            key_arc.tenant.clone(),
            Arc::clone(&key_arc),
            self.config.max_entries,
            cache,
        );
        if let Ok(mut idx) = self.fast_path_branch_index.write() {
            for bid in &branches {
                idx.entry((key_arc.tenant.clone(), bid.clone()))
                    .or_default()
                    .insert(Arc::clone(&key_arc));
            }
        }

        cache.insert(
            key_arc,
            PreParseCachedEntry {
                response: Arc::new(response.clone()),
                wire_bytes,
                include_tokens_estimate,
                planned_cost,
                accesses_sensitive,
                runtime_attribution,
                branches,
                branch_epochs,
                byte_len: measured_bytes,
            },
        );
        true
    }

    /// Invalidates all cached entries referencing `(tenant, branch_id)` and advances the wait-free
    /// branch invalidation epoch so concurrent in-flight reads refuse stale cache insertion.
    pub fn invalidate_branch(&self, tenant: &TenantId, branch_id: &BranchId) -> usize {
        self.bump_branch_epoch(tenant, branch_id);

        let mut count = 0usize;
        if let Some(ref cache) = self.cache {
            let keys_to_remove = self
                .branch_index
                .write()
                .ok()
                .and_then(|mut idx| idx.remove(&(tenant.clone(), branch_id.clone())));
            if let Some(keys) = keys_to_remove {
                count = keys.len();
                for key in &keys {
                    cache.invalidate(key);
                }
                cache.run_pending_tasks();
            }
        }

        if let Some(ref fast_cache) = self.fast_path {
            let fp_keys = self
                .fast_path_branch_index
                .write()
                .ok()
                .and_then(|mut idx| idx.remove(&(tenant.clone(), branch_id.clone())));
            if let Some(keys) = fp_keys {
                for key in &keys {
                    fast_cache.invalidate(key);
                }
                fast_cache.run_pending_tasks();
            }
        }

        if count > 0 {
            self.invalidations
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
        }
        count
    }

    fn epoch_handle(&self, tenant: &TenantId, branch_id: &BranchId) -> Option<Arc<AtomicU64>> {
        let map = self.branch_epochs.load();
        if let Some(counter) = map.get(&(tenant.clone(), branch_id.clone())) {
            return Some(Arc::clone(counter));
        }

        let _guard = self.epoch_write_mu.lock().ok()?;
        let current = self.branch_epochs.load();
        if let Some(counter) = current.get(&(tenant.clone(), branch_id.clone())) {
            return Some(Arc::clone(counter));
        }
        let mut next = (**current).clone();
        let counter = Arc::new(AtomicU64::new(0));
        next.insert((tenant.clone(), branch_id.clone()), Arc::clone(&counter));
        self.branch_epochs.store(Arc::new(next));
        Some(counter)
    }

    fn current_branch_epoch(&self, tenant: &TenantId, branch_id: &BranchId) -> u64 {
        let map = self.branch_epochs.load();
        map.get(&(tenant.clone(), branch_id.clone()))
            .map_or(0, |c| c.load(Ordering::Acquire))
    }

    fn bump_branch_epoch(&self, tenant: &TenantId, branch_id: &BranchId) {
        if let Some(counter) = self.epoch_handle(tenant, branch_id) {
            counter.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Ensures [`ResponseCacheKey`] fields maintain tenant & principal isolation cleanly.
impl ResponseCacheKey {
    /// Converts `(key)` into a deterministic hash key suffix if needed for logging.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"gap.response_cache.key.v1\0");
        hasher.update(self.tenant.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(&self.snapshot_gen.to_le_bytes());
        hasher.update(&self.policy_version.to_le_bytes());
        hasher.update(&self.principal_visibility_hash);
        hasher.update(&self.operation_hash);
        hasher.update(&self.canonical_variables_hash);
        hasher.update(self.transport_origin.as_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use gap_exec::exec::{CostSummary, GapExtensions, GraphqlError, ResponseProvenance};
    use serde_json::json;

    use super::*;

    fn mk_key(tenant: &str, vis_byte: u8) -> ResponseCacheKey {
        ResponseCacheKey {
            tenant: TenantId::new(tenant).expect("tenant"),
            snapshot_gen: 1,
            policy_version: 2,
            principal_visibility_hash: [vis_byte; 32],
            operation_hash: [0xaa; 32],
            canonical_variables_hash: [0xbb; 32],
            transport_origin: "graphql-response+json".to_owned(),
        }
    }

    fn mk_ok_response(val: serde_json::Value, branch: &str, trust: &str) -> ExecResponse {
        ExecResponse {
            data: Some(val),
            errors: Vec::new(),
            extensions: GapExtensions {
                generation: 1,
                cost: CostSummary {
                    planned: 1,
                    actual: 1,
                },
                partial: false,
                receipt: None,
                provenance: vec![ResponseProvenance {
                    step_id: None,
                    field: Some("shopVersion".to_owned()),
                    branch: branch.to_owned(),
                    operation: Some(format!("{branch}.shopVersion")),
                    trust: trust.to_owned(),
                }],
            },
        }
    }

    fn mk_query_meta(branch: &str, tier: TrustTier) -> ResponseCacheEntryMeta {
        let mut branches = BTreeSet::new();
        branches.insert(BranchId::new(branch).expect("branch"));
        ResponseCacheEntryMeta {
            op_kind: OpKind::Query,
            branches,
            branch_trust_tiers: vec![tier],
            tainted: false,
            request_receipt: false,
            byte_len: None,
        }
    }

    // spec: INV-04, INV-09
    #[test]
    fn default_config_is_disabled_and_never_stores_entries() {
        let cache = ResponseCache::default();
        assert!(!cache.is_enabled());
        let key = mk_key("acme", 1);
        let resp = mk_ok_response(json!({ "ok": true }), "shop", "T0");
        let meta = mk_query_meta("shop", TrustTier::T0);
        assert!(!cache.insert_if_cacheable(key.clone(), &resp, &meta, None));
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.entry_count(), 0);
    }

    // spec: INV-04, INV-09, SEC-021
    #[test]
    fn never_caches_mutations_errors_partial_t2_tainted_receipts_or_oversized_entries() {
        let mut cfg = ResponseCacheConfig::enabled_default();
        cfg.max_entry_bytes = 256;
        let cache = ResponseCache::try_new(cfg).expect("cache");
        let key = mk_key("acme", 1);

        // 1. Mutation OpKind rejected.
        let ok_resp = mk_ok_response(json!({ "ok": true }), "shop", "T0");
        let mut mut_meta = mk_query_meta("shop", TrustTier::T0);
        mut_meta.op_kind = OpKind::Mutation;
        assert!(!cache.insert_if_cacheable(key.clone(), &ok_resp, &mut_meta, None));

        // 2. Response with errors rejected.
        let mut err_resp = ok_resp.clone();
        err_resp.errors.push(GraphqlError::new(
            gap_core::error::ErrorCode::Internal,
            "boom",
        ));
        let query_meta = mk_query_meta("shop", TrustTier::T0);
        assert!(!cache.insert_if_cacheable(key.clone(), &err_resp, &query_meta, None));

        // 3. Partial response rejected.
        let mut partial_resp = ok_resp.clone();
        partial_resp.extensions.partial = true;
        assert!(!cache.insert_if_cacheable(key.clone(), &partial_resp, &query_meta, None));

        // 4. T2 branch / provenance rejected.
        let t2_resp = mk_ok_response(json!({ "ok": true }), "shop", "T2");
        assert!(!cache.insert_if_cacheable(key.clone(), &t2_resp, &query_meta, None));
        let t2_meta = mk_query_meta("shop", TrustTier::T2);
        assert!(!cache.insert_if_cacheable(key.clone(), &ok_resp, &t2_meta, None));

        // 5. Tainted response rejected.
        let mut tainted_meta = mk_query_meta("shop", TrustTier::T0);
        tainted_meta.tainted = true;
        assert!(!cache.insert_if_cacheable(key.clone(), &ok_resp, &tainted_meta, None));

        // 6. Signed receipt response rejected.
        let mut rcpt_resp = ok_resp.clone();
        rcpt_resp.extensions.receipt = Some(json!({ "receiptId": "r1" }));
        assert!(!cache.insert_if_cacheable(key.clone(), &rcpt_resp, &query_meta, None));
        let mut rcpt_meta = mk_query_meta("shop", TrustTier::T0);
        rcpt_meta.request_receipt = true;
        assert!(!cache.insert_if_cacheable(key.clone(), &ok_resp, &rcpt_meta, None));

        // 7. Oversized entry rejected.
        let big_resp = mk_ok_response(json!({ "blob": "x".repeat(512) }), "shop", "T0");
        assert!(!cache.insert_if_cacheable(key.clone(), &big_resp, &query_meta, None));
        assert!(cache.get(&key).is_none());

        // 8. Clean T0 read-only response caches and hits cleanly!
        assert!(cache.insert_if_cacheable(key.clone(), &ok_resp, &query_meta, None));
        assert_eq!(cache.get(&key), Some(ok_resp));
    }

    // spec: INV-01, INV-04, INV-09
    #[test]
    fn shards_by_tenant_visibility_snapshot_and_invalidates_branch_and_inflight_writes() {
        let cache = ResponseCache::try_new(ResponseCacheConfig::enabled_default()).expect("cache");
        let tenant_a = TenantId::new("acme").expect("acme");
        let tenant_b = TenantId::new("beta").expect("beta");
        let branch_shop = BranchId::new("shop").expect("shop");

        let k_a1 = mk_key("acme", 1);
        let k_a2 = mk_key("acme", 2);
        let mut k_gen2 = k_a1.clone();
        k_gen2.snapshot_gen = 2;
        let k_b1 = mk_key("beta", 1);

        let r_a1 = mk_ok_response(json!({ "secret": "a1" }), "shop", "T0");
        let r_b1 = mk_ok_response(json!({ "secret": "b1" }), "shop", "T0");
        let meta = mk_query_meta("shop", TrustTier::T0);

        assert!(cache.insert_if_cacheable(k_a1.clone(), &r_a1, &meta, None));
        assert!(cache.insert_if_cacheable(k_b1.clone(), &r_b1, &meta, None));

        // Different principal visibility hash or snapshot_gen misses cleanly.
        assert!(cache.get(&k_a2).is_none());
        assert!(cache.get(&k_gen2).is_none());

        // Concurrent in-flight read captured pre-exec epoch before mutation invalidates branch.
        let pre_exec = cache.capture_branch_epochs(&tenant_a, [&branch_shop]);

        // Invalidate `(acme, shop)` -> evicts `acme` while preserving `beta` (`INV-09`)!
        assert_eq!(cache.invalidate_branch(&tenant_a, &branch_shop), 1);
        assert!(cache.get(&k_a1).is_none());
        assert_eq!(cache.get(&k_b1), Some(r_b1));

        // Stale in-flight read finishing AFTER invalidation must refuse insertion.
        assert!(!cache.insert_if_cacheable(k_a1.clone(), &r_a1, &meta, Some(&pre_exec)));
        assert!(cache.get(&k_a1).is_none());
        let _ = tenant_b;
    }

    // spec: RUN-108, INV-02
    #[test]
    fn fast_path_preserves_wire_bytes_wait_free_epochs_and_strict_key_isolation() {
        let cache = ResponseCache::try_new(ResponseCacheConfig::enabled_default()).expect("cache");
        let tenant_a = TenantId::new("acme").expect("acme");
        let tenant_b = TenantId::new("beta").expect("beta");
        let branch_shop = BranchId::new("shop").expect("shop");

        let resp_a = mk_ok_response(json!({ "shopVersion": "1.4.0" }), "shop", "T0");
        let wire_a = Bytes::from_static(br#"{"data":{"shopVersion":"1.4.0"}}"#);
        let meta = mk_query_meta("shop", TrustTier::T0);

        let key_a = PreParseFastPathKey {
            tenant: tenant_a.clone(),
            snapshot_gen: 7,
            policy_version: 3,
            caller_pre_vis_hash: [0x11; 32],
            doc_blake3: [0x22; 32],
            operation_name: Some("ShopOp".to_owned()),
            canonical_variables_hash: [0x33; 32],
            ext_tokens_estimate: false,
            transport_origin: "http:graphql".to_owned(),
            operation_mode: OperationMode::Hybrid,
            is_registered: false,
        };

        assert!(cache.insert_fast_path_if_cacheable(
            key_a.clone(),
            &resp_a,
            wire_a.clone(),
            false,
            12,
            false,
            None,
            &meta,
            None,
        ));

        let hit = cache.get_fast_path(&key_a).expect("fast-path hit");
        assert_eq!(hit.wire_bytes, wire_a);
        assert_eq!(hit.planned_cost, 12);

        // Changing tenant, policy_version, snapshot_gen, pre_vis_hash, transport_origin, or mode misses cleanly.
        let mut wrong_tenant = key_a.clone();
        wrong_tenant.tenant = tenant_b;
        assert!(cache.get_fast_path(&wrong_tenant).is_none());

        let mut wrong_policy = key_a.clone();
        wrong_policy.policy_version = 4;
        assert!(cache.get_fast_path(&wrong_policy).is_none());

        let mut wrong_vis = key_a.clone();
        wrong_vis.caller_pre_vis_hash = [0x99; 32];
        assert!(cache.get_fast_path(&wrong_vis).is_none());

        let mut wrong_origin = key_a.clone();
        wrong_origin.transport_origin = "ipc:unix".to_owned();
        assert!(cache.get_fast_path(&wrong_origin).is_none());

        let mut wrong_mode = key_a.clone();
        wrong_mode.operation_mode = OperationMode::Safelist;
        assert!(cache.get_fast_path(&wrong_mode).is_none());

        // Pre-serialized ResponseCache store/get_with_wire works too.
        let k_wire = mk_key("acme", 7);
        assert!(cache.insert_if_cacheable_with_wire(
            k_wire.clone(),
            &resp_a,
            Some(wire_a.clone()),
            &meta,
            None,
        ));
        let (cached_arc, cached_bytes) = cache.get_with_wire(&k_wire).expect("wire hit");
        assert_eq!(*cached_arc, resp_a);
        assert_eq!(cached_bytes, Some(wire_a));

        // Branch invalidation bumps wait-free epoch and evicts fast-path entry cleanly.
        let pre_exec = cache.capture_branch_epochs(&tenant_a, [&branch_shop]);
        let _ = cache.invalidate_branch(&tenant_a, &branch_shop);
        assert!(cache.get_fast_path(&key_a).is_none());
        assert!(cache.get_with_wire(&k_wire).is_none());
        assert!(!cache.insert_fast_path_if_cacheable(
            key_a,
            &resp_a,
            Bytes::from_static(br#"{"data":{}}"#),
            false,
            12,
            false,
            None,
            &meta,
            Some(&pre_exec),
        ));
    }
}
