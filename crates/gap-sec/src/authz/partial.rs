//! Cedar equivalence-class partial evaluation helpers (`OPT-009`, `INV-01`, `INV-04`).
//!
//! When a compiled policy set contains no predicate inspecting per-resource identity (`resource.id`,
//! `resource.requester`, bare `resource`, or `resource ==` / `resource in` head constraints), two
//! [`ResourceAttributes`] sharing the same [`ResourceEquivalenceKey`] are mathematically
//! guaranteed to produce bit-for-bit identical [`super::engine::EvalDecision`] outcomes. Policies referencing
//! per-resource identity fail closed back to exact per-resource evaluation (`OPT-001`, `INV-04`).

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

/// Zero-allocation borrowed projection matching [`ResourceEquivalenceKey`] field-for-field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BorrowedEquivalenceKey<'a> {
    kind: ResourceKind,
    tenant: &'a str,
    trust: TrustTier,
    side_effect: SideEffectLevel,
    group: &'a str,
    branch: &'a str,
    classification: &'a str,
    status: BranchStatus,
    space: Option<&'a str>,
}

impl<'a> BorrowedEquivalenceKey<'a> {
    #[inline]
    pub(crate) fn from_resource(resource: &'a ResourceAttributes) -> Self {
        Self {
            kind: resource.kind,
            tenant: resource.tenant.as_str(),
            trust: resource.trust,
            side_effect: resource.side_effect,
            group: resource.group.as_str(),
            branch: resource.branch.as_str(),
            classification: resource.classification.as_str(),
            status: resource.status,
            space: resource.space.as_deref(),
        }
    }
}

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Deterministic non-cryptographic FNV-1a hasher strictly for local per-call equivalence-class
/// deduplication (`OPT-009`). Always paired with full key equality verification (0% false
/// collisions) and never persisted or exposed externally.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Fnv1aBuildHasher;

impl std::hash::BuildHasher for Fnv1aBuildHasher {
    type Hasher = Fnv1aHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        Fnv1aHasher(FNV1A_OFFSET_BASIS)
    }
}

/// FNV-1a 64-bit streaming hasher used by [`Fnv1aBuildHasher`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fnv1aHasher(u64);

impl std::hash::Hasher for Fnv1aHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut hash = self.0;
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV1A_PRIME);
        }
        self.0 = hash;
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
