//! Immutable supergraph snapshot builder, `ArcSwap` publisher, off-thread reclaimer, and attribution-aware auto-rollback (`L3`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod cache;
pub mod canonical;
pub mod compose;
pub mod diff;
pub mod groups;
pub mod handle;
pub mod incremental;
pub mod index;
pub mod publisher;
pub mod rollback;
pub mod symbol_table;

pub use cache::{
    CachedBranchDescriptor, CachedIndexCatalog, CachedIndexElementSummary,
    CachedOperationDescriptor, CachedPeerOrigin, CachedSnapshotMetadata,
    DEFAULT_MAX_CACHE_ENTRY_BYTES, SNAPSHOT_CACHE_DOMAIN_SEPARATOR,
    SNAPSHOT_CACHE_ENVELOPE_VERSION, SnapshotCache, SnapshotCacheConfig, SnapshotCacheError,
    SnapshotCacheKey, SnapshotCacheLoadOutcome, SnapshotCacheMiss, SnapshotCacheResolution,
    SnapshotCacheSignature, SnapshotCacheSigner, SnapshotCacheVerifier, SnapshotSummary,
};
pub use canonical::{
    CanonicalError, canonical_json, canonical_number, canonical_string, cmp_utf16_code_units,
};
pub use compose::{
    BranchInput, ComposedJoinDirective, Composition, CompositionError, CompositionWarning,
    FederatedComposition, compose, compose_with_active_joins,
};
pub use handle::{PublishError, SnapshotBuilder, SnapshotHandle};
pub use index::{
    BoundedElementIndex, DEFAULT_MAX_INDEX_ELEMENTS, ElementIndexBuildConfig,
    ElementVisibilityClass, IndexedElementMeta, MAX_META_SUMMARY_BYTES, MAX_META_SUMMARY_TOKENS,
    PeerOriginMetadata, truncate_meta_summary,
};
pub use symbol_table::{SnapshotSymbolTable, SymbolId};
