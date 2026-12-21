//! Deterministic Cedar policy evaluation engine, delegation intersection, and atomic hot reload
//! (`SEC-012`, `SEC-020`, `SEC-022`, `INV-02`, `INV-04`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use gap_core::context::{ActorRef, AttrValue, Principal, RequestContext};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::TenantId;
use gap_core::snapshot::{BranchStatus, SideEffectLevel, TrustTier};

use super::parser::{
    ActionConstraint, AttrRoot, ClauseKind, CmpOp, Effect, EntityUid, Expr, Literal, Policy,
    PrincipalConstraint, ResourceConstraint, parse_and_validate_policies,
};
use super::partial::{
    BorrowedEquivalenceKey, EquivalenceDecisionBitset, FxBuildHasher, ResourceEquivalenceIndex,
    ResourceEquivalenceKey, policies_have_per_resource_id_predicate,
};
use super::schema::{
    AuthzAction, CedarSchema, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA, ResourceKind,
};
use crate::authn::crypto::{blake3_hash, hex_encode};

/// Evaluation decision outcome (`INV-04`, `SEC-020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    /// Action permitted (`permit` matched and no `forbid` matched).
    Allow,
    /// Action denied (either default deny or at least one `forbid` matched).
    Deny,
}

/// Canonical resource attributes exposed to Cedar policies (`SEC-022`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceAttributes {
    /// Cedar resource entity type (`Element`, `Operation`, `Branch`, etc.).
    pub kind: ResourceKind,
    /// Stable resource identifier (`operation_id`, `branch.field`, `task_id`, etc.).
    pub id: String,
    /// Owning tenant (`SEC-022`).
    pub tenant: TenantId,
    /// Effective trust tier (`T0`, `T1`, `T2`).
    pub trust: TrustTier,
    /// Verified side-effect level (`NONE`, `REVERSIBLE`, `IRREVERSIBLE`, `UNKNOWN`).
    pub side_effect: SideEffectLevel,
    /// Capability group identifier (if applicable).
    pub group: String,
    /// Owning branch slug (if applicable).
    pub branch: String,
    /// Sensitivity classification (`"normal"`, `"pii"`, `"confidential"`, `"restricted"`).
    pub classification: String,
    /// Lifecycle status (`ACTIVE`, `DRIFT`, `QUARANTINED`, `DISABLED`).
    pub status: BranchStatus,
    /// Requester principal ID when resource is an `Approval`.
    pub requester: String,
    /// Vector embedding space identifier (`SEC-022`, `VEC-008`).
    pub space: Option<String>,
}

impl ResourceAttributes {
    /// Builds resource attributes for a tenant-scoped operation or field (`SEC-022`).
    #[must_use]
    pub fn operation(
        id: impl Into<String>,
        tenant: TenantId,
        branch: impl Into<String>,
        trust: TrustTier,
        side_effect: SideEffectLevel,
    ) -> Self {
        Self {
            kind: ResourceKind::Operation,
            id: id.into(),
            tenant,
            trust,
            side_effect,
            group: String::new(),
            branch: branch.into(),
            classification: "normal".to_owned(),
            status: BranchStatus::Active,
            requester: String::new(),
            space: None,
        }
    }

    /// Builds resource attributes for a vector `EmbeddingSpace` (`SEC-021`, `VEC-008`).
    #[must_use]
    pub fn embedding_space(
        space: impl Into<String>,
        tenant: TenantId,
        branch: impl Into<String>,
        trust: TrustTier,
        side_effect: SideEffectLevel,
    ) -> Self {
        let space_id = space.into();
        Self {
            kind: ResourceKind::EmbeddingSpace,
            id: space_id.clone(),
            tenant,
            trust,
            side_effect,
            group: String::new(),
            branch: branch.into(),
            classification: "normal".to_owned(),
            status: BranchStatus::Active,
            requester: String::new(),
            space: Some(space_id),
        }
    }

    #[must_use]
    fn trust_str(&self) -> &'static str {
        match self.trust {
            TrustTier::T0 => "T0",
            TrustTier::T1 => "T1",
            TrustTier::T2 => "T2",
        }
    }

    #[must_use]
    fn side_effect_str(&self) -> &'static str {
        match self.side_effect {
            SideEffectLevel::None => "NONE",
            SideEffectLevel::Reversible => "REVERSIBLE",
            SideEffectLevel::Irreversible => "IRREVERSIBLE",
            SideEffectLevel::Unknown => "UNKNOWN",
        }
    }

    #[must_use]
    fn status_str(&self) -> &'static str {
        match self.status {
            BranchStatus::Active => "ACTIVE",
            BranchStatus::Drift => "DRIFT",
            BranchStatus::Quarantined => "QUARANTINED",
            BranchStatus::Disabled => "DISABLED",
        }
    }
}

/// Request-level Cedar `context` attributes (`SEC-022`, `SEC-084`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzContext {
    /// Authenticated tenant identifier.
    pub tenant: TenantId,
    /// Evaluation timestamp in UNIX milliseconds.
    pub time: i64,
    /// Peer-to-peer delegation hop counter (`INV-20`).
    pub hop: i64,
    /// Deterministic session risk score computed by Rule-of-Two tracker (`0..=100`, `SEC-084`).
    pub risk_score: i64,
    /// Whether an approval record exists for this mutation.
    pub approved: bool,
    /// Whether approver differs from requester (`four-eyes`, `RUN-071`).
    pub approver_is_different: bool,
    /// Whether this request carries tainted cross-step dataflow (`FLOW-008`, `SEC-022`).
    pub tainted_dataflow: bool,
    /// Whether this authorization evaluation is for a saga compensation rollback (`FLOW-011`).
    pub is_compensation: bool,
    /// Context-level effective scopes.
    pub scopes: BTreeSet<String>,
}

impl Default for AuthzContext {
    fn default() -> Self {
        Self::minimal(TenantId::default_tenant())
    }
}

impl AuthzContext {
    /// Constructs an evaluation context pinned to `req_ctx` (`INV-01`, `SEC-010`).
    #[must_use]
    pub fn from_request(req_ctx: &RequestContext, now_unix_ms: i64, risk_score: i64) -> Self {
        Self {
            tenant: req_ctx.tenant.clone(),
            time: now_unix_ms,
            hop: i64::from(req_ctx.hop),
            risk_score,
            approved: false,
            approver_is_different: false,
            tainted_dataflow: false,
            is_compensation: false,
            scopes: req_ctx.principal.scopes.clone(),
        }
    }

    /// Creates a minimal read-only evaluation context for `tenant` (`risk_score = 0`).
    #[must_use]
    pub fn minimal(tenant: TenantId) -> Self {
        Self {
            tenant,
            time: 0,
            hop: 0,
            risk_score: 0,
            approved: false,
            approver_is_different: false,
            tainted_dataflow: false,
            is_compensation: false,
            scopes: BTreeSet::new(),
        }
    }
}

/// Result of evaluating a single Cedar policy request (`SEC-020`, `SEC-024`, `TM-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalDecision {
    /// Final decision (`Allow` or `Deny`).
    pub decision: DecisionKind,
    /// Policy IDs that matched and determined the outcome (recorded strictly in audit logs).
    pub determining_policies: Vec<String>,
    /// Full 64-char BLAKE3 hex version of the compiled policy set (`SEC-020`).
    pub policy_version_hex: String,
    /// Deterministic 64-bit policy digest stored in `Snapshot.policy_version` (`TM-22`).
    pub policy_version_u64: u64,
    /// Principal ID chain evaluated (actor followed by delegators under `SEC-012`).
    pub evaluated_actors: Vec<String>,
}

/// Immutable, compiled Cedar policy set pinned per request without locking (`SEC-020`, `INV-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicySet {
    schema: CedarSchema,
    policies: Vec<Policy>,
    has_per_resource_id_predicate: bool,
    policy_version_hex: String,
    policy_version_u64: u64,
}

impl CompiledPolicySet {
    /// Compiles and validates the repository default `policies/schema.cedarschema` + `policies/default.cedar`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if built-in schema/policy assets fail validation.
    pub fn default_builtin() -> GapResult<Self> {
        Self::compile(DEFAULT_CEDAR_SCHEMA, &[DEFAULT_CEDAR_POLICIES])
    }

    /// Compiles and schema-validates `policy_sources` against `schema_source` (`SEC-020`).
    ///
    /// Computes `policy_version = blake3(canonical_schema || canonical_policies)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on schema or policy validation errors.
    pub fn compile(schema_source: &str, policy_sources: &[&str]) -> GapResult<Self> {
        let schema = CedarSchema::parse(schema_source)?;
        let mut policies = Vec::new();
        for src in policy_sources {
            let parsed = parse_and_validate_policies(src, &schema)?;
            policies.extend(parsed);
        }

        let mut digest_input = String::from(schema.canonical_text.trim());
        digest_input.push('\n');
        let mut sorted_srcs: Vec<&str> = policy_sources.iter().map(|s| s.trim()).collect();
        sorted_srcs.sort_unstable();
        for src in sorted_srcs {
            digest_input.push_str("---\n");
            digest_input.push_str(src);
            digest_input.push('\n');
        }
        let digest = blake3_hash(digest_input.as_bytes());
        let policy_version_hex = hex_encode(&digest);
        let policy_version_u64 = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);

        let has_per_resource_id_predicate = policies_have_per_resource_id_predicate(&policies);

        Ok(Self {
            schema,
            policies,
            has_per_resource_id_predicate,
            policy_version_hex,
            policy_version_u64,
        })
    }

    /// Returns the schema associated with this compiled policy set.
    #[must_use]
    pub const fn schema(&self) -> &CedarSchema {
        &self.schema
    }

    /// Returns the number of loaded Cedar policies.
    #[must_use]
    pub const fn policy_count(&self) -> usize {
        self.policies.len()
    }

    /// Returns the 64-character lowercase hex BLAKE3 digest of this policy set (`SEC-020`).
    #[must_use]
    pub fn policy_version_hex(&self) -> &str {
        &self.policy_version_hex
    }

    /// Returns the 64-bit policy version stored inside `Snapshot.policy_version` (`TM-22`).
    #[must_use]
    pub const fn policy_version_u64(&self) -> u64 {
        self.policy_version_u64
    }

    /// Returns `true` when any policy references `resource.id`, `resource.requester`, bare
    /// `resource`, or `resource ==` / `resource in` head constraints (`OPT-009`, `INV-04`).
    #[must_use]
    pub const fn has_per_resource_id_predicate(&self) -> bool {
        self.has_per_resource_id_predicate
    }

    /// Evaluates a single [`ResourceEquivalenceKey`] when this policy set contains no per-resource
    /// identity predicates (`OPT-009`, `INV-04`).
    ///
    /// Returns `None` when [`Self::has_per_resource_id_predicate`] is `true` so callers fail
    /// closed and fall back to exact per-resource evaluation.
    #[must_use]
    pub fn evaluate_equivalence_class(
        &self,
        principal: &Principal,
        action: AuthzAction,
        key: &ResourceEquivalenceKey,
        context: &AuthzContext,
    ) -> Option<EvalDecision> {
        if self.has_per_resource_id_predicate {
            return None;
        }
        let representative = key.to_resource_attributes();
        Some(self.evaluate_principal(principal, action, &representative, context))
    }

    /// Evaluates a batch of resources with exact equivalence-class caching (`OPT-009`, `INV-04`).
    ///
    /// When [`Self::has_per_resource_id_predicate`] is `false`, each distinct
    /// [`ResourceEquivalenceKey`] is evaluated exactly once and its [`EvalDecision`] is broadcast
    /// to every resource in the same equivalence class (zero-allocation borrowed cache keys).
    /// Otherwise safely falls back to exact per-resource [`Self::evaluate_principal`].
    #[must_use]
    pub fn evaluate_batch_by_class(
        &self,
        principal: &Principal,
        action: AuthzAction,
        resources: &[ResourceAttributes],
        context: &AuthzContext,
    ) -> Vec<EvalDecision> {
        if self.has_per_resource_id_predicate {
            return resources
                .iter()
                .map(|res| self.evaluate_principal(principal, action, res, context))
                .collect();
        }
        let mut cache: HashMap<BorrowedEquivalenceKey<'_>, EvalDecision> = HashMap::new();
        let mut out = Vec::with_capacity(resources.len());
        for res in resources {
            let key = BorrowedEquivalenceKey::from_resource(res);
            let decision = cache
                .entry(key)
                .or_insert_with(|| self.evaluate_principal(principal, action, res, context));
            out.push(decision.clone());
        }
        out
    }

    /// Evaluates a batch of resources with exact equivalence-class caching, returning only the
    /// 1-byte [`DecisionKind`] per resource (`OPT-009`, `INV-04`).
    ///
    /// Avoids cloning [`EvalDecision`] metadata (`String` and `Vec<String>`) for each resource in
    /// the batch. Uses a stack-allocated 256-slot (2 KiB) open-addressing inline table for up to
    /// 128 equivalence classes (load factor <= 50%, zero `HashMap` heap allocation) with a lazy
    /// overflow `HashMap` fallback keyed by borrowed [`ResourceEquivalenceKey`] fields and exact
    /// key equality checks (0% false collisions). When [`Self::has_per_resource_id_predicate`] is
    /// `true`, safely falls back to exact per-resource [`Self::evaluate_principal`].
    #[must_use]
    pub fn evaluate_decisions_by_class(
        &self,
        principal: &Principal,
        action: AuthzAction,
        resources: &[ResourceAttributes],
        context: &AuthzContext,
    ) -> Vec<DecisionKind> {
        if self.has_per_resource_id_predicate {
            return resources
                .iter()
                .map(|res| {
                    self.evaluate_principal(principal, action, res, context)
                        .decision
                })
                .collect();
        }
        if resources.is_empty() {
            return Vec::new();
        }
        const INLINE_SLOTS: usize = 256;
        const INLINE_MASK: usize = INLINE_SLOTS - 1;
        const INLINE_MASK_U64: u64 = 255;
        const MAX_INLINE_CLASSES: usize = 128;
        let mut slots = [0u64; INLINE_SLOTS];
        let mut entries: Vec<(BorrowedEquivalenceKey<'_>, DecisionKind)> =
            Vec::with_capacity(32.min(resources.len()));
        let mut overflow: Option<HashMap<BorrowedEquivalenceKey<'_>, DecisionKind, FxBuildHasher>> =
            None;
        let mut out = Vec::with_capacity(resources.len());
        for res in resources {
            let key = BorrowedEquivalenceKey::from_resource(res);
            let hash = key.hash_fast();
            let tag = hash & !0xffu64;
            let mut pos = usize::try_from(hash & INLINE_MASK_U64).unwrap_or(0);
            let mut hit = None;
            loop {
                let slot_val = slots[pos];
                if slot_val == 0 {
                    break;
                }
                if (slot_val & !0xffu64) == tag {
                    let idx_plus_1 = usize::try_from(slot_val & 0xffu64).unwrap_or(0);
                    if let Some(idx) = idx_plus_1.checked_sub(1)
                        && let Some((cached_key, cached_decision)) = entries.get(idx)
                        && cached_key.eq_fast(&key)
                    {
                        hit = Some(*cached_decision);
                        break;
                    }
                }
                pos = (pos + 1) & INLINE_MASK;
            }
            let decision = match hit {
                Some(d) => d,
                None => {
                    if entries.len() < MAX_INLINE_CLASSES && slots[pos] == 0 {
                        let d = self
                            .evaluate_principal(principal, action, res, context)
                            .decision;
                        entries.push((key, d));
                        let idx_plus_1 = u64::try_from(entries.len()).unwrap_or(0);
                        if idx_plus_1 != 0 {
                            slots[pos] = tag | idx_plus_1;
                        }
                        d
                    } else {
                        let map = overflow.get_or_insert_with(|| {
                            HashMap::with_capacity_and_hasher(64, FxBuildHasher)
                        });
                        if let Some(&cached) = map.get(&key) {
                            cached
                        } else {
                            let d = self
                                .evaluate_principal(principal, action, res, context)
                                .decision;
                            map.insert(key, d);
                            d
                        }
                    }
                }
            };
            out.push(decision);
        }
        out
    }

    /// Evaluates a snapshot-pinned [`ResourceEquivalenceIndex`] via equivalence-class bitset
    /// partial evaluation (`OPT-009`, `INV-01`, `INV-02`, `INV-04`).
    ///
    /// When `!self.has_per_resource_id_predicate` and `resources.len() == index.len()`, executes
    /// full deterministic Cedar evaluation ([`Self::evaluate_principal`]) once per equivalence
    /// class and merges allowed classes via `u64` bitwise OR (`64` resources per word). When any
    /// policy inspects per-resource identity (`resource.id` / `resource.requester`) or
    /// `resources.len()` does not match `index.len()`, fails closed to exact per-resource
    /// [`Self::evaluate_principal`].
    #[must_use]
    pub fn evaluate_indexed_bitset(
        &self,
        index: &ResourceEquivalenceIndex,
        resources: &[ResourceAttributes],
        principal: &Principal,
        action: AuthzAction,
        context: &AuthzContext,
    ) -> EquivalenceDecisionBitset {
        if self.has_per_resource_id_predicate || resources.len() != index.len() {
            let mut words = vec![0_u64; resources.len().div_ceil(64)];
            for (idx, res) in resources.iter().enumerate() {
                if self
                    .evaluate_principal(principal, action, res, context)
                    .decision
                    == DecisionKind::Allow
                    && let Some(slot) = words.get_mut(idx / 64)
                {
                    *slot |= 1_u64 << (idx % 64);
                }
            }
            return EquivalenceDecisionBitset::from_words(resources.len(), words);
        }

        let mut words = vec![0_u64; index.word_len()];
        for cls in index.classes() {
            if self
                .evaluate_principal(principal, action, cls.representative(), context)
                .decision
                == DecisionKind::Allow
                && let Some(dst_slice) = words.get_mut(cls.first_word()..)
            {
                for (dst, &src) in dst_slice.iter_mut().zip(cls.words().iter()) {
                    *dst |= src;
                }
            }
        }
        EquivalenceDecisionBitset::from_words(index.len(), words)
    }

    /// Evaluates a single principal (`actor`) without delegators (`INV-04`).
    #[must_use]
    pub fn evaluate_single(
        &self,
        actor: &Principal,
        action: AuthzAction,
        resource: &ResourceAttributes,
        context: &AuthzContext,
    ) -> EvalDecision {
        let mut forbid_ids = Vec::new();
        let mut permit_ids = Vec::new();

        for policy in &self.policies {
            if policy_matches(policy, actor, action, resource, context) {
                match policy.effect {
                    Effect::Forbid => forbid_ids.push(policy.id.clone()),
                    Effect::Permit => permit_ids.push(policy.id.clone()),
                }
            }
        }

        let (decision, determining_policies) = if !forbid_ids.is_empty() {
            (DecisionKind::Deny, forbid_ids)
        } else if !permit_ids.is_empty() {
            (DecisionKind::Allow, permit_ids)
        } else {
            (DecisionKind::Deny, Vec::new())
        };

        EvalDecision {
            decision,
            determining_policies,
            policy_version_hex: self.policy_version_hex.clone(),
            policy_version_u64: self.policy_version_u64,
            evaluated_actors: vec![actor.id.clone()],
        }
    }

    /// Evaluates an actor together with an explicit list of delegation subjects (`SEC-012`).
    ///
    /// An action is allowed iff policy permits it for `actor` **and** every delegator in
    /// `delegators` (strict intersection semantics). Both sides are recorded in `evaluated_actors`.
    #[must_use]
    pub fn evaluate_with_delegators(
        &self,
        actor: &Principal,
        delegators: &[Principal],
        action: AuthzAction,
        resource: &ResourceAttributes,
        context: &AuthzContext,
    ) -> EvalDecision {
        let synthesized: Vec<Principal>;
        let effective_delegators: &[Principal] =
            if delegators.is_empty() && !actor.delegation.is_empty() {
                synthesized = actor
                    .delegation
                    .iter()
                    .map(|actor_ref| synthesize_delegator_principal(actor, actor_ref))
                    .collect();
                &synthesized
            } else {
                delegators
            };

        let mut all_actors = Vec::with_capacity(1 + effective_delegators.len());
        all_actors.push(actor.id.clone());
        let actor_res = self.evaluate_single(actor, action, resource, context);
        if actor_res.decision == DecisionKind::Deny {
            for d in effective_delegators {
                all_actors.push(d.id.clone());
            }
            return EvalDecision {
                decision: DecisionKind::Deny,
                determining_policies: actor_res.determining_policies,
                policy_version_hex: self.policy_version_hex.clone(),
                policy_version_u64: self.policy_version_u64,
                evaluated_actors: all_actors,
            };
        }

        let mut permits = actor_res.determining_policies;
        for delegator in effective_delegators {
            all_actors.push(delegator.id.clone());
            let sub_res = self.evaluate_single(delegator, action, resource, context);
            if sub_res.decision == DecisionKind::Deny {
                return EvalDecision {
                    decision: DecisionKind::Deny,
                    determining_policies: sub_res.determining_policies,
                    policy_version_hex: self.policy_version_hex.clone(),
                    policy_version_u64: self.policy_version_u64,
                    evaluated_actors: all_actors,
                };
            }
            permits.extend(sub_res.determining_policies);
        }

        EvalDecision {
            decision: DecisionKind::Allow,
            determining_policies: permits,
            policy_version_hex: self.policy_version_hex.clone(),
            policy_version_u64: self.policy_version_u64,
            evaluated_actors: all_actors,
        }
    }

    /// Evaluates `principal` alongside any embedded `principal.delegation` entries (`SEC-012`).
    ///
    /// For embedded [`ActorRef`] entries where full group membership is not supplied separately,
    /// synthetic subject principals inherit `principal.tenant` and any `delegator:<id>:groups`
    /// / `delegated_scopes` attributes, never elevated admin/operator groups from the outer actor.
    #[must_use]
    pub fn evaluate_principal(
        &self,
        principal: &Principal,
        action: AuthzAction,
        resource: &ResourceAttributes,
        context: &AuthzContext,
    ) -> EvalDecision {
        self.evaluate_with_delegators(principal, &[], action, resource, context)
    }
}

fn synthesize_delegator_principal(outer: &Principal, actor_ref: &ActorRef) -> Principal {
    let mut sub = Principal::new(actor_ref.id.clone(), actor_ref.kind, outer.tenant.clone());
    // Scopes embedded in `RequestContext` after RFC 8693 exchange are always intersected with
    // `outer.scopes` so tampered attributes can never widen permissions (`SEC-012`).
    if let Some(AttrValue::List(delegated_scopes)) = outer.attrs.get("delegated_scopes") {
        sub.scopes = delegated_scopes
            .iter()
            .filter(|s| outer.scopes.contains(*s))
            .cloned()
            .collect();
    } else {
        sub.scopes = outer.scopes.clone();
    }
    let group_key = format!("delegator:{}:groups", actor_ref.id);
    if let Some(groups) = outer.attrs.get(&group_key) {
        sub.attrs.insert("groups".to_owned(), groups.clone());
    }
    sub
}

/// Atomic policy store supporting hot reload with rollback-on-failure (`SEC-020`, `INV-02`).
///
/// Request evaluation pins the returned `Arc<CompiledPolicySet>` once per request and holds
/// zero locks during authorization checks.
#[derive(Debug)]
pub struct PolicyStore {
    active: Mutex<Arc<CompiledPolicySet>>,
}

impl PolicyStore {
    /// Initializes a store from the compiled policy set.
    #[must_use]
    pub fn new(initial: CompiledPolicySet) -> Self {
        Self {
            active: Mutex::new(Arc::new(initial)),
        }
    }

    /// Initializes a store loaded with the built-in `policies/schema.cedarschema` and `policies/default.cedar`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if built-in policy compilation fails.
    pub fn default_builtin() -> GapResult<Self> {
        Ok(Self::new(CompiledPolicySet::default_builtin()?))
    }

    /// Pins the currently active immutable policy set (`INV-01`, `INV-02`).
    #[must_use]
    pub fn pin(&self) -> Arc<CompiledPolicySet> {
        match self.active.lock() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Atomically validates and publishes a new schema + policy set (`SEC-020`).
    ///
    /// If validation or parsing fails, returns `Err` and preserves the previously active
    /// [`CompiledPolicySet`] unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if compilation fails.
    pub fn reload(
        &self,
        schema_source: &str,
        policy_sources: &[&str],
    ) -> GapResult<Arc<CompiledPolicySet>> {
        let compiled = CompiledPolicySet::compile(schema_source, policy_sources)?;
        let next = Arc::new(compiled);
        match self.active.lock() {
            Ok(mut guard) => {
                *guard = Arc::clone(&next);
            }
            Err(mut poisoned) => {
                **poisoned.get_mut() = Arc::clone(&next);
            }
        }
        Ok(next)
    }
}

fn principal_groups(principal: &Principal) -> Vec<&str> {
    let mut groups = Vec::new();
    if let Some(val) = principal
        .attrs
        .get("groups")
        .or_else(|| principal.attrs.get("group"))
    {
        match val {
            AttrValue::Text(s) => groups.push(s.as_str()),
            AttrValue::List(items) => {
                for item in items {
                    groups.push(item.as_str());
                }
            }
            AttrValue::Bool(_) | AttrValue::Int(_) => {}
        }
    }
    groups
}

fn policy_matches(
    policy: &Policy,
    principal: &Principal,
    action: AuthzAction,
    resource: &ResourceAttributes,
    context: &AuthzContext,
) -> bool {
    if !match_principal(&policy.principal, principal) {
        return false;
    }
    if !match_action(&policy.action, action) {
        return false;
    }
    if !match_resource(&policy.resource, resource) {
        return false;
    }
    let mut indeterminate = false;
    for (kind, expr) in &policy.clauses {
        match eval_expr(expr, principal, resource, context) {
            Some(EvalValue::Bool(val)) => {
                let satisfied = match kind {
                    ClauseKind::When => val,
                    ClauseKind::Unless => !val,
                };
                if !satisfied {
                    return false;
                }
            }
            _ => {
                indeterminate = true;
            }
        }
    }
    if indeterminate {
        // Fail closed on unresolved evaluation errors/missing optional attributes:
        // a `permit` never grants access on an error, and a `forbid` never silently drops out.
        return matches!(policy.effect, Effect::Forbid);
    }
    true
}

fn match_principal(constraint: &PrincipalConstraint, principal: &Principal) -> bool {
    match constraint {
        PrincipalConstraint::Any => true,
        PrincipalConstraint::Eq(uid) => uid.entity_type == "Principal" && uid.id == principal.id,
        PrincipalConstraint::In(uid) => {
            if uid.entity_type == "Group" {
                principal_groups(principal).contains(&uid.id.as_str())
            } else {
                uid.entity_type == "Principal" && uid.id == principal.id
            }
        }
    }
}

fn match_action(constraint: &ActionConstraint, action: AuthzAction) -> bool {
    match constraint {
        ActionConstraint::Any => true,
        ActionConstraint::Eq(expected) => *expected == action,
        ActionConstraint::In(set) => set.contains(&action),
    }
}

fn match_resource(constraint: &ResourceConstraint, resource: &ResourceAttributes) -> bool {
    match constraint {
        ResourceConstraint::Any => true,
        ResourceConstraint::Eq(uid) => {
            uid.entity_type == resource.kind.as_str() && uid.id == resource.id
        }
        ResourceConstraint::In(uid) => {
            if uid.entity_type == "Branch" {
                (resource.kind == ResourceKind::Branch && resource.id == uid.id)
                    || resource.branch == uid.id
            } else if uid.entity_type == "Tenant" {
                (resource.kind == ResourceKind::Tenant && resource.id == uid.id)
                    || resource.tenant.as_str() == uid.id
            } else {
                uid.entity_type == resource.kind.as_str() && uid.id == resource.id
            }
        }
        ResourceConstraint::IsType(ty) => resource.kind.as_str() == ty,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvalValue {
    Bool(bool),
    Long(i64),
    String(String),
    Entity(EntityUid),
    Set(Vec<EvalValue>),
}

fn eval_expr(
    expr: &Expr,
    principal: &Principal,
    resource: &ResourceAttributes,
    context: &AuthzContext,
) -> Option<EvalValue> {
    match expr {
        Expr::Literal(lit) => Some(match lit {
            Literal::Bool(b) => EvalValue::Bool(*b),
            Literal::Long(n) => EvalValue::Long(*n),
            Literal::String(s) => EvalValue::String(s.clone()),
            Literal::Entity(e) => EvalValue::Entity(e.clone()),
        }),
        Expr::Set(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_expr(item, principal, resource, context)?);
            }
            Some(EvalValue::Set(out))
        }
        Expr::Attr { root, attr } => eval_attr(*root, attr, principal, resource, context),
        Expr::RootEntity(AttrRoot::Principal) => Some(EvalValue::Entity(EntityUid {
            entity_type: "Principal".to_owned(),
            id: principal.id.clone(),
        })),
        Expr::RootEntity(AttrRoot::Resource) => Some(EvalValue::Entity(EntityUid {
            entity_type: resource.kind.as_str().to_owned(),
            id: resource.id.clone(),
        })),
        Expr::RootEntity(AttrRoot::Context) => None,
        Expr::Has { root, attr } => Some(EvalValue::Bool(
            eval_attr(*root, attr, principal, resource, context).is_some(),
        )),
        Expr::Not(inner) => match eval_expr(inner, principal, resource, context)? {
            EvalValue::Bool(b) => Some(EvalValue::Bool(!b)),
            _ => None,
        },
        Expr::And(lhs, rhs) => match eval_expr(lhs, principal, resource, context) {
            Some(EvalValue::Bool(false)) => Some(EvalValue::Bool(false)),
            Some(EvalValue::Bool(true)) => match eval_expr(rhs, principal, resource, context) {
                Some(EvalValue::Bool(b)) => Some(EvalValue::Bool(b)),
                _ => None,
            },
            None => {
                if matches!(
                    eval_expr(rhs, principal, resource, context),
                    Some(EvalValue::Bool(false))
                ) {
                    Some(EvalValue::Bool(false))
                } else {
                    None
                }
            }
            _ => None,
        },
        Expr::Or(lhs, rhs) => match eval_expr(lhs, principal, resource, context) {
            Some(EvalValue::Bool(true)) => Some(EvalValue::Bool(true)),
            Some(EvalValue::Bool(false)) => match eval_expr(rhs, principal, resource, context) {
                Some(EvalValue::Bool(b)) => Some(EvalValue::Bool(b)),
                _ => None,
            },
            None => {
                if matches!(
                    eval_expr(rhs, principal, resource, context),
                    Some(EvalValue::Bool(true))
                ) {
                    Some(EvalValue::Bool(true))
                } else {
                    None
                }
            }
            _ => None,
        },
        Expr::Cmp { op, lhs, rhs } => {
            let l = eval_expr(lhs, principal, resource, context)?;
            let r = eval_expr(rhs, principal, resource, context)?;
            eval_cmp(*op, &l, &r).map(EvalValue::Bool)
        }
        Expr::In { lhs, rhs } => {
            let EvalValue::Entity(lhs_uid) = eval_expr(lhs, principal, resource, context)? else {
                return None;
            };
            let r = eval_expr(rhs, principal, resource, context)?;
            match (&**lhs, r) {
                (Expr::RootEntity(AttrRoot::Resource), EvalValue::Entity(uid)) => Some(
                    EvalValue::Bool(match_resource(&ResourceConstraint::In(uid), resource)),
                ),
                (Expr::RootEntity(AttrRoot::Principal), EvalValue::Entity(uid)) => Some(
                    EvalValue::Bool(match_principal(&PrincipalConstraint::In(uid), principal)),
                ),
                (_, EvalValue::Entity(rhs_uid)) => Some(EvalValue::Bool(lhs_uid == rhs_uid)),
                (lhs_expr, EvalValue::Set(set)) => {
                    let mut uids = Vec::with_capacity(set.len());
                    for item in set {
                        let EvalValue::Entity(uid) = item else {
                            return None;
                        };
                        uids.push(uid);
                    }
                    let matched = match lhs_expr {
                        Expr::RootEntity(AttrRoot::Resource) => uids
                            .into_iter()
                            .any(|uid| match_resource(&ResourceConstraint::In(uid), resource)),
                        Expr::RootEntity(AttrRoot::Principal) => uids
                            .into_iter()
                            .any(|uid| match_principal(&PrincipalConstraint::In(uid), principal)),
                        _ => uids.into_iter().any(|uid| lhs_uid == uid),
                    };
                    Some(EvalValue::Bool(matched))
                }
                _ => None,
            }
        }
        Expr::Contains { target, item } => {
            let t = eval_expr(target, principal, resource, context)?;
            let i = eval_expr(item, principal, resource, context)?;
            match t {
                EvalValue::Set(set) => {
                    if let Some(first) = set.first()
                        && std::mem::discriminant(first) != std::mem::discriminant(&i)
                    {
                        return None;
                    }
                    Some(EvalValue::Bool(set.contains(&i)))
                }
                _ => None,
            }
        }
        Expr::StartsWith { target, prefix } => {
            let EvalValue::String(s) = eval_expr(target, principal, resource, context)? else {
                return None;
            };
            let EvalValue::String(p) = eval_expr(prefix, principal, resource, context)? else {
                return None;
            };
            Some(EvalValue::Bool(s.starts_with(&p)))
        }
        Expr::Like { lhs, pattern } => {
            let EvalValue::String(s) = eval_expr(lhs, principal, resource, context)? else {
                return None;
            };
            Some(EvalValue::Bool(pattern.matches(&s)))
        }
    }
}

fn eval_attr(
    root: AttrRoot,
    attr: &str,
    principal: &Principal,
    resource: &ResourceAttributes,
    context: &AuthzContext,
) -> Option<EvalValue> {
    match root {
        AttrRoot::Principal => match attr {
            "id" => Some(EvalValue::String(principal.id.clone())),
            "kind" => Some(EvalValue::String(principal.kind.as_str().to_owned())),
            "tenant" => Some(EvalValue::String(principal.tenant.as_str().to_owned())),
            "scopes" => Some(EvalValue::Set(
                principal
                    .scopes
                    .iter()
                    .map(|s| EvalValue::String(s.clone()))
                    .collect(),
            )),
            other => principal.attrs.get(other).map(attr_value_to_eval),
        },
        AttrRoot::Resource => match attr {
            "id" => Some(EvalValue::String(resource.id.clone())),
            "tenant" => Some(EvalValue::String(resource.tenant.as_str().to_owned())),
            "trust" => Some(EvalValue::String(resource.trust_str().to_owned())),
            "sideEffect" => Some(EvalValue::String(resource.side_effect_str().to_owned())),
            "group" => Some(EvalValue::String(resource.group.clone())),
            "branch" => Some(EvalValue::String(resource.branch.clone())),
            "classification" => Some(EvalValue::String(resource.classification.clone())),
            "status" => Some(EvalValue::String(resource.status_str().to_owned())),
            "requester" => Some(EvalValue::String(resource.requester.clone())),
            "space" => resource.space.clone().map(EvalValue::String),
            _ => None,
        },
        AttrRoot::Context => match attr {
            "tenant" => Some(EvalValue::String(context.tenant.as_str().to_owned())),
            "time" => Some(EvalValue::Long(context.time)),
            "hop" => Some(EvalValue::Long(context.hop)),
            "riskScore" => Some(EvalValue::Long(context.risk_score)),
            "approved" => Some(EvalValue::Bool(context.approved)),
            "approverIsDifferent" => Some(EvalValue::Bool(context.approver_is_different)),
            "taintedDataflow" => Some(EvalValue::Bool(context.tainted_dataflow)),
            "isCompensation" => Some(EvalValue::Bool(context.is_compensation)),
            "scopes" => Some(EvalValue::Set(
                context
                    .scopes
                    .iter()
                    .map(|s| EvalValue::String(s.clone()))
                    .collect(),
            )),
            _ => None,
        },
    }
}

fn attr_value_to_eval(v: &AttrValue) -> EvalValue {
    match v {
        AttrValue::Bool(b) => EvalValue::Bool(*b),
        AttrValue::Int(n) => EvalValue::Long(*n),
        AttrValue::Text(s) => EvalValue::String(s.clone()),
        AttrValue::List(items) => {
            EvalValue::Set(items.iter().map(|s| EvalValue::String(s.clone())).collect())
        }
    }
}

fn eval_values_equal(lhs: &EvalValue, rhs: &EvalValue) -> Option<bool> {
    if std::mem::discriminant(lhs) != std::mem::discriminant(rhs) {
        return None;
    }
    match (lhs, rhs) {
        (EvalValue::Set(a), EvalValue::Set(b)) => {
            Some(a.iter().all(|item| b.contains(item)) && b.iter().all(|item| a.contains(item)))
        }
        _ => Some(lhs == rhs),
    }
}

fn eval_cmp(op: CmpOp, lhs: &EvalValue, rhs: &EvalValue) -> Option<bool> {
    match op {
        CmpOp::Eq => eval_values_equal(lhs, rhs),
        CmpOp::Ne => eval_values_equal(lhs, rhs).map(|eq| !eq),
        CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
            let (EvalValue::Long(a), EvalValue::Long(b)) = (lhs, rhs) else {
                return None;
            };
            Some(match op {
                CmpOp::Lt => a < b,
                CmpOp::Le => a <= b,
                CmpOp::Gt => a > b,
                CmpOp::Ge => a >= b,
                CmpOp::Eq | CmpOp::Ne => false,
            })
        }
    }
}

/// Validates Cedar error conversion helper when policy set fails reload.
#[must_use]
pub fn config_policy_error(msg: impl Into<String>) -> GapError {
    GapError::new(ErrorCode::ValidationError, msg)
}

#[cfg(test)]
mod tests {
    use gap_core::context::PrincipalKind;

    use super::*;

    // spec: OPT-009
    // spec: INV-04
    #[test]
    fn opt_009_evaluate_decisions_by_class_inline_and_overflow_exact_parity() {
        let policy_src = r#"
            permit(
                principal,
                action == Action::"Execute",
                resource is Operation
            ) when {
                principal.tenant == resource.tenant &&
                resource.status == "ACTIVE" &&
                resource.classification != "restricted"
            };
            forbid(
                principal,
                action == Action::"Execute",
                resource is Operation
            ) when {
                resource.branch == "branch_13" ||
                resource.sideEffect == "IRREVERSIBLE"
            };
        "#;
        let policies = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src]).unwrap();
        let tenant_a = TenantId::default_tenant();
        let tenant_b = TenantId::new("tenant-b").unwrap();
        let principal = Principal {
            id: "agent:opt009".to_owned(),
            kind: PrincipalKind::Agent,
            tenant: tenant_a.clone(),
            scopes: BTreeSet::new(),
            attrs: Default::default(),
            delegation: Vec::new(),
        };
        let ctx = AuthzContext::minimal(tenant_a.clone());

        // 1. Empty batch.
        assert!(
            policies
                .evaluate_decisions_by_class(&principal, AuthzAction::Execute, &[], &ctx)
                .is_empty()
        );

        // 2. 32 classes (inline open-addressing table path, repeated 4x).
        let inline_batch: Vec<ResourceAttributes> = (0..128)
            .map(|i| {
                let cls = i % 32;
                let tenant = if cls & 1 == 0 {
                    tenant_a.clone()
                } else {
                    tenant_b.clone()
                };
                let trust = if cls & 2 == 0 {
                    TrustTier::T0
                } else {
                    TrustTier::T1
                };
                let side_effect = if cls & 4 == 0 {
                    SideEffectLevel::None
                } else {
                    SideEffectLevel::Irreversible
                };
                let mut r = ResourceAttributes::operation(
                    format!("op.inline.{i}"),
                    tenant,
                    format!("branch_{}", cls % 4),
                    trust,
                    side_effect,
                );
                r.classification = if cls & 8 == 0 {
                    "normal".to_owned()
                } else {
                    "restricted".to_owned()
                };
                r.status = if cls & 16 == 0 {
                    BranchStatus::Active
                } else {
                    BranchStatus::Disabled
                };
                r
            })
            .collect();
        let expected_inline: Vec<DecisionKind> = inline_batch
            .iter()
            .map(|r| {
                policies
                    .evaluate_principal(&principal, AuthzAction::Execute, r, &ctx)
                    .decision
            })
            .collect();
        let actual_inline = policies.evaluate_decisions_by_class(
            &principal,
            AuthzAction::Execute,
            &inline_batch,
            &ctx,
        );
        assert_eq!(actual_inline, expected_inline);

        // 3. 200 distinct classes across 2 tenants (> MAX_INLINE_CLASSES=128), repeated 2x.
        let overflow_batch: Vec<ResourceAttributes> = (0..400)
            .map(|i| {
                let cls = i % 200;
                let tenant = if cls % 2 == 0 {
                    tenant_a.clone()
                } else {
                    tenant_b.clone()
                };
                let mut r = ResourceAttributes::operation(
                    format!("op.overflow.{i}"),
                    tenant,
                    format!("branch_{}", cls / 2),
                    TrustTier::T0,
                    SideEffectLevel::None,
                );
                r.group = if cls % 5 == 0 {
                    "grp_a".to_owned()
                } else {
                    String::new()
                };
                r.space = if cls % 7 == 0 {
                    Some(format!("sp_{}", cls % 3))
                } else {
                    None
                };
                r
            })
            .collect();
        let expected_overflow: Vec<DecisionKind> = overflow_batch
            .iter()
            .map(|r| {
                policies
                    .evaluate_principal(&principal, AuthzAction::Execute, r, &ctx)
                    .decision
            })
            .collect();
        let actual_overflow = policies.evaluate_decisions_by_class(
            &principal,
            AuthzAction::Execute,
            &overflow_batch,
            &ctx,
        );
        assert_eq!(actual_overflow, expected_overflow);
        assert!(actual_overflow.contains(&DecisionKind::Allow));
        assert!(actual_overflow.contains(&DecisionKind::Deny));
    }

    // spec: OPT-009
    // spec: INV-04
    #[test]
    fn opt_009_evaluate_indexed_bitset_matches_exact_and_fails_closed_on_id_predicate() {
        let policy_src = r#"
            permit(
                principal,
                action == Action::"Execute",
                resource is Operation
            ) when {
                principal.tenant == resource.tenant &&
                resource.status == "ACTIVE" &&
                resource.classification != "restricted"
            };
            forbid(
                principal,
                action == Action::"Execute",
                resource is Operation
            ) when {
                resource.branch == "branch_3" ||
                resource.sideEffect == "IRREVERSIBLE"
            };
        "#;
        let policies = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src]).unwrap();
        let tenant_a = TenantId::default_tenant();
        let tenant_b = TenantId::new("tenant-b").unwrap();
        let principal = Principal {
            id: "agent:opt009-bitset".to_owned(),
            kind: PrincipalKind::Agent,
            tenant: tenant_a.clone(),
            scopes: BTreeSet::new(),
            attrs: Default::default(),
            delegation: Vec::new(),
        };
        let ctx = AuthzContext::minimal(tenant_a.clone());

        // 1. Empty index and batch.
        let empty_index = ResourceEquivalenceIndex::build(&[]);
        assert!(empty_index.is_empty());
        assert_eq!(empty_index.class_count(), 0);
        let empty_bs = policies.evaluate_indexed_bitset(
            &empty_index,
            &[],
            &principal,
            AuthzAction::Execute,
            &ctx,
        );
        assert!(empty_bs.is_empty());
        assert_eq!(empty_bs.allowed_count(), 0);
        assert!(!empty_bs.is_allowed(0));

        // 2. Multi-tenant, multi-class snapshot-pinned index exact bit-for-bit parity.
        let resources: Vec<ResourceAttributes> = (0..260)
            .map(|i| {
                let cls = i % 32;
                let tenant = if cls & 1 == 0 {
                    tenant_a.clone()
                } else {
                    tenant_b.clone()
                };
                let trust = if cls & 2 == 0 {
                    TrustTier::T0
                } else {
                    TrustTier::T1
                };
                let side_effect = if cls & 4 == 0 {
                    SideEffectLevel::None
                } else {
                    SideEffectLevel::Irreversible
                };
                let mut r = ResourceAttributes::operation(
                    format!("op.inline.{i}"),
                    tenant,
                    format!("branch_{}", cls % 4),
                    trust,
                    side_effect,
                );
                r.classification = if cls & 8 == 0 {
                    "normal".to_owned()
                } else {
                    "restricted".to_owned()
                };
                r.status = if cls & 16 == 0 {
                    BranchStatus::Active
                } else {
                    BranchStatus::Disabled
                };
                r
            })
            .collect();
        let eq_index = ResourceEquivalenceIndex::build(&resources);
        assert_eq!(eq_index.len(), resources.len());
        assert_eq!(eq_index.class_count(), 32);

        let expected: Vec<DecisionKind> = resources
            .iter()
            .map(|r| {
                policies
                    .evaluate_principal(&principal, AuthzAction::Execute, r, &ctx)
                    .decision
            })
            .collect();
        let expected_allows = expected
            .iter()
            .filter(|d| **d == DecisionKind::Allow)
            .count();
        let bitset = policies.evaluate_indexed_bitset(
            &eq_index,
            &resources,
            &principal,
            AuthzAction::Execute,
            &ctx,
        );
        assert_eq!(bitset.to_decisions(), expected);
        assert_eq!(bitset.allowed_count(), expected_allows);
        assert!(expected_allows > 0 && expected_allows < resources.len());
        assert!(!bitset.is_allowed(resources.len()));
        assert!(!bitset.as_words().is_empty());

        // 3. Fail-closed exact parity when policy inspects `resource.id`.
        let id_policy_src = format!(
            r#"{policy_src}
            forbid(
                principal,
                action == Action::"Execute",
                resource is Operation
            ) when {{
                resource.id == "op.inline.0"
            }};
            "#
        );
        let id_policies =
            CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[&id_policy_src]).unwrap();
        assert!(id_policies.has_per_resource_id_predicate);
        let id_expected: Vec<DecisionKind> = resources
            .iter()
            .map(|r| {
                id_policies
                    .evaluate_principal(&principal, AuthzAction::Execute, r, &ctx)
                    .decision
            })
            .collect();
        let id_bitset = id_policies.evaluate_indexed_bitset(
            &eq_index,
            &resources,
            &principal,
            AuthzAction::Execute,
            &ctx,
        );
        assert_eq!(id_bitset.to_decisions(), id_expected);
        assert!(!id_bitset.is_allowed(0));

        // 4. Fail-closed exact parity when `resources.len() != index.len()`.
        let short_slice = &resources[..17];
        let short_expected: Vec<DecisionKind> = short_slice
            .iter()
            .map(|r| {
                policies
                    .evaluate_principal(&principal, AuthzAction::Execute, r, &ctx)
                    .decision
            })
            .collect();
        let short_bitset = policies.evaluate_indexed_bitset(
            &eq_index,
            short_slice,
            &principal,
            AuthzAction::Execute,
            &ctx,
        );
        assert_eq!(short_bitset.len(), short_slice.len());
        assert_eq!(short_bitset.to_decisions(), short_expected);
    }
}
