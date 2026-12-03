//! Immutable supergraph snapshot builder, `ArcSwap` publisher, off-thread reclaimer, and attribution-aware auto-rollback (`L3`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod canonical;
pub mod compose;
pub mod diff;
pub mod groups;
pub mod handle;
pub mod incremental;
pub mod index;
pub mod publisher;
pub mod rollback;

pub use canonical::{
    CanonicalError, canonical_json, canonical_number, canonical_string, cmp_utf16_code_units,
};
pub use compose::{
    BranchInput, ComposedJoinDirective, Composition, CompositionError, CompositionWarning,
    FederatedComposition, compose, compose_with_active_joins,
};
pub use handle::{PublishError, SnapshotBuilder, SnapshotHandle};
pub use index::{
    BoundedElementIndex, DEFAULT_MAX_INDEX_ELEMENTS, ElementIndexBuildConfig, IndexedElementMeta,
    MAX_META_SUMMARY_BYTES, MAX_META_SUMMARY_TOKENS, PeerOriginMetadata, truncate_meta_summary,
};
