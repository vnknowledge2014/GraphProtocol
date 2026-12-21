//! Cedar equivalence-class partial evaluation helpers (`OPT-009`, `INV-01`, `INV-04`).
//!
//! When a compiled policy set contains no predicate inspecting per-resource identity (`resource.id`,
//! `resource.requester`, bare `resource`, or `resource ==` / `resource in` head constraints), two
//! [`ResourceAttributes`] sharing the same [`ResourceEquivalenceKey`] are mathematically
//! guaranteed to produce bit-for-bit identical [`super::engine::EvalDecision`] outcomes. Policies referencing
//! per-resource identity fail closed back to exact per-resource evaluation (`OPT-001`, `INV-04`).

use std::collections::HashMap;

use gap_core::ids::TenantId;
use gap_core::snapshot::{BranchStatus, SideEffectLevel, TrustTier};

use super::engine::ResourceAttributes;
use super::parser::{AttrRoot, Expr, Policy, ResourceConstraint};
use super::schema::ResourceKind;

/// Hashable resource equivalence class containing every attribute read by Cedar policies except
/// per-resource identity fields (`id` and `requester`; `OPT-009`, `INV-04`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceEquivalenceKey {
    /// Cedar resource entity type.
    pub kind: ResourceKind,
    /// Owning tenant (`INV-09`).
    pub tenant: TenantId,
    /// Effective trust tier (`T0`, `T1`, `T2`).
    pub trust: TrustTier,
    /// Verified side-effect level.
    pub side_effect: SideEffectLevel,
    /// Capability group identifier.
    pub group: String,
    /// Owning branch slug.
    pub branch: String,
    /// Sensitivity classification.
    pub classification: String,
    /// Lifecycle status.
    pub status: BranchStatus,
    /// Optional vector embedding space identifier (`VEC-008`).
    pub space: Option<String>,
}

impl ResourceEquivalenceKey {
    /// Projects `resource` onto its equivalence class by dropping `id` and `requester`.
    #[must_use]
    pub fn from_resource(resource: &ResourceAttributes) -> Self {
        Self {
            kind: resource.kind,
            tenant: resource.tenant.clone(),
            trust: resource.trust,
            side_effect: resource.side_effect,
            group: resource.group.clone(),
            branch: resource.branch.clone(),
            classification: resource.classification.clone(),
            status: resource.status,
            space: resource.space.clone(),
        }
    }

    /// Materializes a representative [`ResourceAttributes`] with empty `id` and `requester`.
    ///
    /// Safe for Cedar evaluation ONLY when `!CompiledPolicySet::has_per_resource_id_predicate()`.
    #[must_use]
    pub fn to_resource_attributes(&self) -> ResourceAttributes {
        ResourceAttributes {
            kind: self.kind,
            id: String::new(),
            tenant: self.tenant.clone(),
            trust: self.trust,
            side_effect: self.side_effect,
            group: self.group.clone(),
            branch: self.branch.clone(),
            classification: self.classification.clone(),
            status: self.status,
            requester: String::new(),
            space: self.space.clone(),
        }
    }
}

#[inline]
const fn kind_tag(kind: ResourceKind) -> u8 {
    match kind {
        ResourceKind::Element => 0,
        ResourceKind::Operation => 1,
        ResourceKind::Branch => 2,
        ResourceKind::EmbeddingSpace => 3,
        ResourceKind::Tenant => 4,
        ResourceKind::Task => 5,
        ResourceKind::Approval => 6,
        ResourceKind::Proposal => 7,
    }
}

#[inline]
const fn trust_tag(trust: TrustTier) -> u8 {
    match trust {
        TrustTier::T0 => 0,
        TrustTier::T1 => 1,
        TrustTier::T2 => 2,
    }
}

#[inline]
const fn side_effect_tag(side_effect: SideEffectLevel) -> u8 {
    match side_effect {
        SideEffectLevel::None => 0,
        SideEffectLevel::Reversible => 1,
        SideEffectLevel::Irreversible => 2,
        SideEffectLevel::Unknown => 3,
    }
}

#[inline]
const fn status_tag(status: BranchStatus) -> u8 {
    match status {
        BranchStatus::Active => 0,
        BranchStatus::Drift => 1,
        BranchStatus::Quarantined => 2,
        BranchStatus::Disabled => 3,
    }
}

/// Zero-allocation borrowed projection matching [`ResourceEquivalenceKey`] field-for-field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BorrowedEquivalenceKey<'a> {
    flags: u32,
    tenant: &'a str,
    group: &'a str,
    branch: &'a str,
    classification: &'a str,
    space: Option<&'a str>,
}

impl<'a> BorrowedEquivalenceKey<'a> {
    #[inline]
    pub(crate) fn from_resource(resource: &'a ResourceAttributes) -> Self {
        let flags = u32::from(kind_tag(resource.kind))
            | (u32::from(trust_tag(resource.trust)) << 8)
            | (u32::from(side_effect_tag(resource.side_effect)) << 16)
            | (u32::from(status_tag(resource.status)) << 24);
        Self {
            flags,
            tenant: resource.tenant.as_str(),
            group: resource.group.as_str(),
            branch: resource.branch.as_str(),
            classification: resource.classification.as_str(),
            space: resource.space.as_deref(),
        }
    }

    /// Computes a fast avalanched 64-bit FxHash over packed enum tags, lengths, and string bytes
    /// for local per-call equivalence-class lookup (`OPT-009`). Always paired with [`Self::eq_fast`].
    #[inline]
    pub(crate) fn hash_fast(&self) -> u64 {
        let mut h = fx_mix(FX_SEED, u64::from(self.flags));
        let lens = u64::from(u16::try_from(self.tenant.len()).unwrap_or(u16::MAX))
            | (u64::from(u16::try_from(self.branch.len()).unwrap_or(u16::MAX)) << 16)
            | (u64::from(u16::try_from(self.classification.len()).unwrap_or(u16::MAX)) << 32)
            | (u64::from(u16::try_from(self.group.len()).unwrap_or(u16::MAX)) << 48);
        h = fx_mix(h, lens);
        h = fx_hash_bytes(h, self.tenant.as_bytes());
        h = fx_hash_bytes(h, self.branch.as_bytes());
        h = fx_hash_bytes(h, self.classification.as_bytes());
        if !self.group.is_empty() {
            h = fx_hash_bytes(h, self.group.as_bytes());
        }
        if let Some(space) = self.space {
            h = fx_mix(h, u64::try_from(space.len()).unwrap_or(u64::MAX));
            h = fx_hash_bytes(h, space.as_bytes());
        }
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }

    /// Fast exact equality comparison ordered from packed enum flags and string lengths to
    /// byte equality (0% false collisions).
    #[inline]
    pub(crate) fn eq_fast(&self, other: &Self) -> bool {
        if self.flags != other.flags
            || self.tenant.len() != other.tenant.len()
            || self.group.len() != other.group.len()
            || self.branch.len() != other.branch.len()
            || self.classification.len() != other.classification.len()
        {
            return false;
        }
        let space_eq = match (self.space, other.space) {
            (None, None) => true,
            (Some(a), Some(b)) => a.len() == b.len() && a.as_bytes() == b.as_bytes(),
            _ => false,
        };
        space_eq
            && self.tenant.as_bytes() == other.tenant.as_bytes()
            && self.branch.as_bytes() == other.branch.as_bytes()
            && self.classification.as_bytes() == other.classification.as_bytes()
            && self.group.as_bytes() == other.group.as_bytes()
    }
}

const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
const fn fx_mix(hash: u64, word: u64) -> u64 {
    (hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED)
}

#[inline]
fn fx_hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    let len = bytes.len();
    if len == 0 {
        return hash;
    }
    if len <= 8 {
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(bytes);
        return fx_mix(hash, u64::from_le_bytes(buf));
    }
    let (chunks, mut rest) = bytes.as_chunks::<8>();
    for chunk in chunks {
        hash = fx_mix(hash, u64::from_le_bytes(*chunk));
    }
    if let Some((head, tail)) = rest.split_first_chunk::<4>() {
        hash = fx_mix(hash, u64::from(u32::from_le_bytes(*head)));
        rest = tail;
    }
    if let Some((head, tail)) = rest.split_first_chunk::<2>() {
        hash = fx_mix(hash, u64::from(u16::from_le_bytes(*head)));
        rest = tail;
    }
    if let Some(&b) = rest.first() {
        hash = fx_mix(hash, u64::from(b));
    }
    hash
}

/// Deterministic non-cryptographic FxHash builder strictly for local per-call equivalence-class
/// deduplication (`OPT-009`). Always paired with full key equality verification (0% false
/// collisions) and never persisted or exposed externally.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FxBuildHasher;

impl std::hash::BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher::default()
    }
}

/// Word-at-a-time 64-bit FxHash streaming hasher used by [`FxBuildHasher`] and the
/// direct-mapped equivalence-class cache.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FxHasher(u64);

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut hash = self.0;
        let (chunks, mut rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            hash = fx_mix(hash, u64::from_le_bytes(*chunk));
        }
        if let Some((head, tail)) = rest.split_first_chunk::<4>() {
            hash = fx_mix(hash, u64::from(u32::from_le_bytes(*head)));
            rest = tail;
        }
        if let Some((head, tail)) = rest.split_first_chunk::<2>() {
            hash = fx_mix(hash, u64::from(u16::from_le_bytes(*head)));
            rest = tail;
        }
        if let Some(&b) = rest.first() {
            hash = fx_mix(hash, u64::from(b));
        }
        self.0 = hash;
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.0 = fx_mix(self.0, u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.0 = fx_mix(self.0, u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = fx_mix(self.0, u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = fx_mix(self.0, i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.0 = fx_mix(self.0, i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// Returns `true` if any policy in `policies` can inspect `resource.id` or `resource.requester`
/// (either directly via attributes/`has`, via bare `resource`, or via `resource ==` /
/// `resource in` head constraints).
#[must_use]
pub fn policies_have_per_resource_id_predicate(policies: &[Policy]) -> bool {
    policies.iter().any(|policy| {
        constraint_uses_per_resource_identity(&policy.resource)
            || policy
                .clauses
                .iter()
                .any(|(_, expr)| expr_uses_per_resource_identity(expr))
    })
}

fn constraint_uses_per_resource_identity(constraint: &ResourceConstraint) -> bool {
    match constraint {
        ResourceConstraint::Any | ResourceConstraint::IsType(_) => false,
        // `Eq` always compares `resource.id`; `In` also compares `resource.id` for matching entity
        // types (e.g. `resource in Branch::"b"` when `resource.kind == Branch`).
        ResourceConstraint::Eq(_) | ResourceConstraint::In(_) => true,
    }
}

fn expr_uses_per_resource_identity(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(_) => false,
        Expr::Set(items) => items.iter().any(expr_uses_per_resource_identity),
        Expr::Attr {
            root: AttrRoot::Resource,
            attr,
        }
        | Expr::Has {
            root: AttrRoot::Resource,
            attr,
        } => attr == "id" || attr == "requester",
        Expr::Attr { .. } | Expr::Has { .. } => false,
        Expr::RootEntity(AttrRoot::Resource) => true,
        Expr::RootEntity(AttrRoot::Principal | AttrRoot::Context) => false,
        Expr::Not(inner) => expr_uses_per_resource_identity(inner),
        Expr::And(lhs, rhs)
        | Expr::Or(lhs, rhs)
        | Expr::Cmp { lhs, rhs, .. }
        | Expr::In { lhs, rhs } => {
            expr_uses_per_resource_identity(lhs) || expr_uses_per_resource_identity(rhs)
        }
        Expr::Contains { target, item } => {
            expr_uses_per_resource_identity(target) || expr_uses_per_resource_identity(item)
        }
        Expr::StartsWith { target, prefix } => {
            expr_uses_per_resource_identity(target) || expr_uses_per_resource_identity(prefix)
        }
        Expr::Like { lhs, .. } => expr_uses_per_resource_identity(lhs),
    }
}

/// Compact `u64` word-aligned membership bitmask for one Cedar equivalence class (`OPT-009`).
#[derive(Debug, Clone)]
pub(crate) struct EquivalenceClassMask {
    representative: ResourceAttributes,
    first_word: usize,
    words: Vec<u64>,
}

impl EquivalenceClassMask {
    #[inline]
    pub(crate) const fn representative(&self) -> &ResourceAttributes {
        &self.representative
    }

    #[inline]
    pub(crate) const fn first_word(&self) -> usize {
        self.first_word
    }

    #[inline]
    pub(crate) fn words(&self) -> &[u64] {
        &self.words
    }
}

/// Snapshot-pinned equivalence-class bitset index enabling O(1)-word Cedar partial evaluation
/// across immutable resource slices (`OPT-009`, `INV-01`, `INV-02`, `INV-04`).
#[derive(Debug, Clone)]
pub struct ResourceEquivalenceIndex {
    len: usize,
    word_len: usize,
    classes: Vec<EquivalenceClassMask>,
}

impl ResourceEquivalenceIndex {
    /// Partitions `resources` by [`ResourceEquivalenceKey`] in deterministic first-seen order
    /// and precomputes compact `u64` bitmask slices for each equivalence class (`OPT-009`).
    #[must_use]
    pub fn build(resources: &[ResourceAttributes]) -> Self {
        let mut by_key: HashMap<BorrowedEquivalenceKey<'_>, usize, FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);
        let mut groups: Vec<(ResourceEquivalenceKey, Vec<usize>)> = Vec::new();
        for (idx, res) in resources.iter().enumerate() {
            let borrowed = BorrowedEquivalenceKey::from_resource(res);
            if let Some(&group_idx) = by_key.get(&borrowed) {
                if let Some((_, positions)) = groups.get_mut(group_idx) {
                    positions.push(idx);
                }
            } else {
                let group_idx = groups.len();
                let owned_key = ResourceEquivalenceKey::from_resource(res);
                groups.push((owned_key, vec![idx]));
                by_key.insert(borrowed, group_idx);
            }
        }
        let classes = groups
            .into_iter()
            .filter_map(|(key, positions)| {
                let first_pos = *positions.first()?;
                let last_pos = *positions.last()?;
                let first_word = first_pos / 64;
                let last_word = last_pos / 64;
                let mut words = vec![0_u64; last_word - first_word + 1];
                for pos in positions {
                    if let Some(slot) = words.get_mut((pos / 64) - first_word) {
                        *slot |= 1_u64 << (pos % 64);
                    }
                }
                Some(EquivalenceClassMask {
                    representative: key.to_resource_attributes(),
                    first_word,
                    words,
                })
            })
            .collect();
        Self {
            len: resources.len(),
            word_len: resources.len().div_ceil(64),
            classes,
        }
    }

    /// Returns the total number of indexed resources.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero resources are indexed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the number of `u64` words required to cover all indexed resources.
    #[must_use]
    pub const fn word_len(&self) -> usize {
        self.word_len
    }

    /// Returns the number of distinct equivalence classes stored in this index.
    #[must_use]
    pub fn class_count(&self) -> usize {
        self.classes.len()
    }

    #[inline]
    pub(crate) fn classes(&self) -> &[EquivalenceClassMask] {
        &self.classes
    }
}

/// Compact bitset of per-resource authorization outcomes (`1` = `Allow`, `0` = `Deny`; `OPT-009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivalenceDecisionBitset {
    len: usize,
    words: Vec<u64>,
}

impl EquivalenceDecisionBitset {
    pub(crate) fn from_words(len: usize, words: Vec<u64>) -> Self {
        Self { len, words }
    }

    /// Returns the number of resource positions represented by this bitset.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when this bitset covers zero resources.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` iff `idx < self.len()` and resource `idx` is permitted (`Allow`).
    #[must_use]
    pub fn is_allowed(&self, idx: usize) -> bool {
        if idx >= self.len {
            return false;
        }
        self.words
            .get(idx / 64)
            .is_some_and(|w| (*w & (1_u64 << (idx % 64))) != 0)
    }

    /// Returns the [`super::engine::DecisionKind`] for resource position `idx`.
    #[must_use]
    pub fn decision_at(&self, idx: usize) -> super::engine::DecisionKind {
        if self.is_allowed(idx) {
            super::engine::DecisionKind::Allow
        } else {
            super::engine::DecisionKind::Deny
        }
    }

    /// Counts the total number of permitted (`Allow`) resources in this bitset.
    #[must_use]
    pub fn allowed_count(&self) -> usize {
        self.words
            .iter()
            .map(|w| usize::try_from(w.count_ones()).unwrap_or(0))
            .sum()
    }

    /// Borrows the raw `u64` backing words of this bitset.
    #[must_use]
    pub fn as_words(&self) -> &[u64] {
        &self.words
    }

    /// Expands the bitset into one [`super::engine::DecisionKind`] per indexed resource position.
    #[must_use]
    pub fn to_decisions(&self) -> Vec<super::engine::DecisionKind> {
        let mut out = Vec::with_capacity(self.len);
        for idx in 0..self.len {
            out.push(self.decision_at(idx));
        }
        out
    }
}
