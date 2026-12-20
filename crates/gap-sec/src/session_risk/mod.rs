//! Per-session Rule-of-Two risk tracking feeding Cedar `context.riskScore` (`SEC-084`, `INV-09`, `TM-05`).

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gap_core::clock::{Clock, SystemClock};
use gap_core::context::{Principal, RequestContext};
use gap_core::ids::TenantId;
use gap_core::snapshot::{SideEffectLevel, TrustTier};

use crate::authn::crypto::{blake3_hash, hex_encode};
use crate::authz::engine::AuthzContext;

/// Default session risk flag retention window (`1 h`, `SEC-084`).
pub const DEFAULT_SESSION_RISK_TTL: Duration = Duration::from_secs(3600);

/// Default bounded capacity of the in-memory session risk table (`INV-10`).
pub const DEFAULT_MAX_RISK_SESSIONS: usize = 65_536;

/// Risk score threshold at which `policies/default.cedar` requires four-eyes approval (`SEC-084`).
pub const RULE_OF_TWO_HIGH_RISK_SCORE: i64 = 100;

/// Tenant-scoped session identifier `(tenant, principal_id, context_id)` (`SEC-084`, `INV-09`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionRiskKey {
    /// Owning tenant (`INV-09`: prevents cross-tenant session collision).
    pub tenant: TenantId,
    /// Authenticated principal subject identifier.
    pub principal_id: String,
    /// Gateway session / conversation `context_id`.
    pub context_id: String,
}

impl SessionRiskKey {
    /// Builds a tenant-scoped session key (`INV-09`).
    #[must_use]
    pub fn new(
        tenant: TenantId,
        principal_id: impl Into<String>,
        context_id: impl Into<String>,
    ) -> Self {
        Self {
            tenant,
            principal_id: principal_id.into(),
            context_id: context_id.into(),
        }
    }
}

/// Rule-of-Two flags tracked per session (`SEC-084`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleOfTwoFlags {
    /// `A`: ingested untrusted content during this session window.
    pub a_ingested_untrusted: bool,
    /// `B`: accessed sensitive data (`classification >= confidential`, incl. `@pii`).
    pub b_accessed_sensitive: bool,
    /// `C`: performed or requested an external side effect (`Reversible` / `Irreversible` / `Unknown`).
    pub c_external_side_effect: bool,
}

impl RuleOfTwoFlags {
    /// Combines two flag sets via logical OR.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            a_ingested_untrusted: self.a_ingested_untrusted || other.a_ingested_untrusted,
            b_accessed_sensitive: self.b_accessed_sensitive || other.b_accessed_sensitive,
            c_external_side_effect: self.c_external_side_effect || other.c_external_side_effect,
        }
    }

    /// Returns `true` when `A ∧ B ∧ C` holds (`SEC-084`).
    #[must_use]
    pub const fn all_three(self) -> bool {
        self.a_ingested_untrusted && self.b_accessed_sensitive && self.c_external_side_effect
    }

    /// Deterministic risk score (`0` / `30` / `60` / `100`) compatible with `policies/default.cedar`.
    ///
    /// - 0 flags -> `0`
    /// - 1 flag -> `30`
    /// - 2 flags -> `60` (`< 80`, so normal read scopes continue uninterrupted)
    /// - 3 flags (`A ∧ B ∧ C`) -> `100` (triggers Cedar `forbid-mutate-rule-of-two-high-risk`)
    #[must_use]
    pub const fn risk_score(self) -> i64 {
        if self.all_three() {
            RULE_OF_TWO_HIGH_RISK_SCORE
        } else {
            let count = (self.a_ingested_untrusted as i64)
                + (self.b_accessed_sensitive as i64)
                + (self.c_external_side_effect as i64);
            count * 30
        }
    }
}

/// Action characteristics contributed by a candidate gateway request (`SEC-084`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionRiskContribution {
    /// Whether the action consumes untrusted (`T2` / unverified) content (`Flag A`).
    pub ingests_untrusted: bool,
    /// Whether the action accesses sensitive data (`confidential` / `restricted` / `pii`, `Flag B`).
    pub accesses_sensitive: bool,
    /// Verified side-effect level of the requested action (`Flag C` when not `None`).
    pub side_effect: SideEffectLevel,
}

impl Default for ActionRiskContribution {
    fn default() -> Self {
        Self {
            ingests_untrusted: false,
            accesses_sensitive: false,
            side_effect: SideEffectLevel::None,
        }
    }
}

impl ActionRiskContribution {
    /// Converts this action descriptor into its contributed Rule-of-Two flags.
    #[must_use]
    pub const fn into_flags(self) -> RuleOfTwoFlags {
        RuleOfTwoFlags {
            a_ingested_untrusted: self.ingests_untrusted,
            b_accessed_sensitive: self.accesses_sensitive,
            c_external_side_effect: !matches!(self.side_effect, SideEffectLevel::None),
        }
    }

    /// Returns `true` if `classification` meets the `confidential` threshold for Flag `B`.
    #[must_use]
    pub fn is_sensitive_classification(classification: &str) -> bool {
        let lower = classification.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "confidential" | "restricted" | "pii" | "secret"
        )
    }
}

/// Evaluation outcome produced before/during Cedar policy evaluation (`SEC-084`, `FLOW-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRiskAssessment {
    /// Flags already recorded on the session before evaluating the candidate action.
    pub prior_flags: RuleOfTwoFlags,
    /// Flags if the candidate action executes (`prior ∪ action`).
    pub effective_flags: RuleOfTwoFlags,
    /// Deterministic `context.riskScore` passed to Cedar.
    pub risk_score: i64,
    /// `true` when `A ∧ B ∧ C` or tainted `A -> C` dataflow holds (`requires human approval`).
    pub requires_human_approval: bool,
    /// `true` when active untrusted input (`A`) flows into a side-effecting action (`C`) (`FLOW-008`).
    pub tainted_dataflow: bool,
}

/// Static & session inputs for evaluating Rule-of-Two risk on a pipeline DAG step (`FLOW-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineStepRiskInput {
    /// Trust tier of the step's own branch (`T0`, `T1`, `T2`).
    pub step_trust: TrustTier,
    /// Sensitivity classification of the step (`"normal"`, `"confidential"`, `"pii"`, `"restricted"`).
    pub step_classification: String,
    /// Verified side-effect level of the step (`None` for read-only steps).
    pub side_effect: SideEffectLevel,
    /// `true` when the step consumes an explicit `VALUE` or `FOREACH_ITEM` dataflow binding.
    pub has_dataflow_binding: bool,
    /// `(trust_tier, classification)` metadata for all transitive `dataflow_ancestors` of this step.
    pub ancestor_metadata: Vec<(TrustTier, String)>,
}

/// Derives a deterministic fallback `contextId` when a caller omits `contextId` (`FLOW-008`, `INV-09`).
///
/// Never produces a random UUID, preventing split-request Rule-of-Two evasion.
#[must_use]
pub fn derive_fallback_context_id(
    tenant: &TenantId,
    principal_id: &str,
    auth_session_or_conn_id: &str,
) -> String {
    let mut input = Vec::with_capacity(
        tenant.as_str().len() + principal_id.len() + auth_session_or_conn_id.len() + 2,
    );
    input.extend_from_slice(tenant.as_str().as_bytes());
    input.push(0);
    input.extend_from_slice(principal_id.as_bytes());
    input.push(0);
    input.extend_from_slice(auth_session_or_conn_id.as_bytes());
    let digest = blake3_hash(&input);
    format!("ctx-{}", hex_encode(&digest[..16]))
}

/// Configuration for [`SessionRiskTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRiskConfig {
    /// Decay duration for inactive sessions (`session.ttl`, default `1 h`, `SEC-084`).
    pub ttl: Duration,
    /// Maximum tracked sessions before oldest-idle eviction.
    pub max_sessions: usize,
}

impl Default for SessionRiskConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_SESSION_RISK_TTL,
            max_sessions: DEFAULT_MAX_RISK_SESSIONS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct PrincipalRiskKey {
    tenant: TenantId,
    principal_id: String,
}

#[derive(Debug, Clone, Copy)]
struct SessionEntry {
    flags: RuleOfTwoFlags,
    last_updated_ms: i64,
}

#[derive(Debug, Clone, Copy, Default)]
struct PrincipalEntry {
    a_ingested_untrusted: bool,
    b_accessed_sensitive: bool,
    latched_high_risk: bool,
    last_updated_ms: i64,
}

impl PrincipalEntry {
    const fn into_flags(self) -> RuleOfTwoFlags {
        RuleOfTwoFlags {
            a_ingested_untrusted: self.a_ingested_untrusted || self.latched_high_risk,
            b_accessed_sensitive: self.b_accessed_sensitive || self.latched_high_risk,
            // Never latch standalone C onto the principal rollup so clean mutations do not inflate read risk.
            c_external_side_effect: self.latched_high_risk,
        }
    }
}

#[derive(Debug, Default)]
struct TrackerState {
    sessions: BTreeMap<SessionRiskKey, SessionEntry>,
    principals: BTreeMap<PrincipalRiskKey, PrincipalEntry>,
}

/// Thread-safe, bounded, TTL-decaying Rule-of-Two tracker (`SEC-084`, `FLOW-008`, `INV-09`).
///
/// Uses an internal non-async `Mutex` held only across O(1) map updates (never across `.await`).
/// Maintains both per-`(tenant, principal_id, context_id)` flags and a `(tenant, principal_id)`
/// anti-evasion rollup so rotating `contextId` cannot clear active `A`/`B`/`high_risk` flags.
#[derive(Debug, Clone)]
pub struct SessionRiskTracker {
    cfg: SessionRiskConfig,
    clock: Arc<dyn Clock>,
    state: Arc<Mutex<TrackerState>>,
}

impl SessionRiskTracker {
    /// Creates a new tracker backed by [`SystemClock`].
    #[must_use]
    pub fn new(cfg: SessionRiskConfig) -> Self {
        Self::with_clock(cfg, Arc::new(SystemClock))
    }

    /// Creates a new tracker using a caller-supplied [`Clock`] (deterministic tests).
    #[must_use]
    pub fn with_clock(cfg: SessionRiskConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            cfg,
            clock,
            state: Arc::new(Mutex::new(TrackerState::default())),
        }
    }

    /// Evaluates whether executing `action` under `key` triggers `A ∧ B ∧ C` or `A -> C` (`SEC-084`, `FLOW-008`).
    ///
    /// When `commit == true`, updates both the session's active flags and the `(tenant, principal_id)`
    /// anti-evasion rollup (`A`, `B`, `latched_high_risk`) and refreshes `session.ttl`.
    #[must_use]
    pub fn evaluate_and_update(
        &self,
        key: &SessionRiskKey,
        action: ActionRiskContribution,
        commit: bool,
    ) -> SessionRiskAssessment {
        let now_ms = self.clock.unix_millis();
        let ttl_ms = i64::try_from(self.cfg.ttl.as_millis()).unwrap_or(i64::MAX);
        let action_flags = action.into_flags();

        let Ok(mut guard) = self.state.lock() else {
            // Mutex poisoned fallback: fail closed at maximum risk so mutations cannot bypass approval.
            let max_flags = RuleOfTwoFlags {
                a_ingested_untrusted: true,
                b_accessed_sensitive: true,
                c_external_side_effect: true,
            };
            return SessionRiskAssessment {
                prior_flags: max_flags,
                effective_flags: max_flags,
                risk_score: RULE_OF_TWO_HIGH_RISK_SCORE,
                requires_human_approval: true,
                tainted_dataflow: true,
            };
        };

        // Prune expired session entry for `key` if its TTL elapsed (`SEC-084`).
        let ctx_flags = match guard.sessions.get(key).copied() {
            Some(entry) if now_ms.saturating_sub(entry.last_updated_ms) < ttl_ms => entry.flags,
            Some(_) => {
                guard.sessions.remove(key);
                RuleOfTwoFlags::default()
            }
            None => RuleOfTwoFlags::default(),
        };

        // Look up `(tenant, principal_id)` anti-evasion rollup across rotated `contextId`s (`FLOW-008`).
        let pkey = PrincipalRiskKey {
            tenant: key.tenant.clone(),
            principal_id: key.principal_id.clone(),
        };
        let principal_entry = match guard.principals.get(&pkey).copied() {
            Some(entry) if now_ms.saturating_sub(entry.last_updated_ms) < ttl_ms => entry,
            Some(_) => {
                guard.principals.remove(&pkey);
                PrincipalEntry::default()
            }
            None => PrincipalEntry::default(),
        };

        let prior_flags = ctx_flags.union(principal_entry.into_flags());
        let effective_flags = prior_flags.union(action_flags);
        let risk_score = effective_flags.risk_score();
        let tainted_dataflow = (prior_flags.a_ingested_untrusted
            || action_flags.a_ingested_untrusted)
            && action_flags.c_external_side_effect;
        let requires_human_approval = effective_flags.all_three() || tainted_dataflow;

        if commit {
            enforce_bounded_capacity(
                &mut guard.sessions,
                &key.tenant,
                now_ms,
                ttl_ms,
                self.cfg.max_sessions,
            );
            guard.sessions.insert(
                key.clone(),
                SessionEntry {
                    flags: effective_flags,
                    last_updated_ms: now_ms,
                },
            );

            // Latch A, B, and high-risk (never standalone C) onto `(tenant, principal_id)`.
            let next_a =
                principal_entry.a_ingested_untrusted || effective_flags.a_ingested_untrusted;
            let next_b =
                principal_entry.b_accessed_sensitive || effective_flags.b_accessed_sensitive;
            let next_high = principal_entry.latched_high_risk || effective_flags.all_three();
            if next_a || next_b || next_high {
                enforce_bounded_principal_capacity(
                    &mut guard.principals,
                    &key.tenant,
                    now_ms,
                    ttl_ms,
                    self.cfg.max_sessions,
                );
                guard.principals.insert(
                    pkey,
                    PrincipalEntry {
                        a_ingested_untrusted: next_a,
                        b_accessed_sensitive: next_b,
                        latched_high_risk: next_high,
                        last_updated_ms: now_ms,
                    },
                );
            }
        }

        SessionRiskAssessment {
            prior_flags,
            effective_flags,
            risk_score,
            requires_human_approval,
            tainted_dataflow,
        }
    }

    /// Returns active `(flags, risk_score)` for `key`, or `None` if absent/expired (`SEC-084`).
    #[must_use]
    pub fn peek(&self, key: &SessionRiskKey) -> Option<(RuleOfTwoFlags, i64)> {
        let now_ms = self.clock.unix_millis();
        let ttl_ms = i64::try_from(self.cfg.ttl.as_millis()).unwrap_or(i64::MAX);
        let Ok(mut guard) = self.state.lock() else {
            return Some((
                RuleOfTwoFlags {
                    a_ingested_untrusted: true,
                    b_accessed_sensitive: true,
                    c_external_side_effect: true,
                },
                RULE_OF_TWO_HIGH_RISK_SCORE,
            ));
        };
        match guard.sessions.get(key).copied() {
            Some(entry) if now_ms.saturating_sub(entry.last_updated_ms) < ttl_ms => {
                Some((entry.flags, entry.flags.risk_score()))
            }
            Some(_) => {
                guard.sessions.remove(key);
                None
            }
            None => None,
        }
    }

    /// Builds a Cedar [`AuthzContext`] pinned to `req_ctx` with live Rule-of-Two `riskScore` and
    /// `taintedDataflow` (`SEC-084`, `FLOW-008`).
    #[must_use]
    pub fn authz_context(
        &self,
        req_ctx: &RequestContext,
        context_id: impl Into<String>,
        action: ActionRiskContribution,
        commit: bool,
    ) -> (AuthzContext, SessionRiskAssessment) {
        let key = SessionRiskKey::new(
            req_ctx.tenant.clone(),
            req_ctx.principal.id.clone(),
            context_id,
        );
        let assessment = self.evaluate_and_update(&key, action, commit);
        let mut ctx =
            AuthzContext::from_request(req_ctx, self.clock.unix_millis(), assessment.risk_score);
        ctx.tainted_dataflow = assessment.tainted_dataflow;
        (ctx, assessment)
    }

    /// Builds a Cedar [`AuthzContext`] for `principal` with live Rule-of-Two `riskScore` and
    /// `taintedDataflow` (`SEC-084`, `FLOW-008`).
    #[must_use]
    pub fn authz_context_for_principal(
        &self,
        principal: &Principal,
        context_id: impl Into<String>,
        action: ActionRiskContribution,
        commit: bool,
    ) -> (AuthzContext, SessionRiskAssessment) {
        let key = SessionRiskKey::new(principal.tenant.clone(), principal.id.clone(), context_id);
        let assessment = self.evaluate_and_update(&key, action, commit);
        let ctx = AuthzContext {
            tenant: principal.tenant.clone(),
            time: self.clock.unix_millis(),
            hop: 0,
            risk_score: assessment.risk_score,
            approved: false,
            approver_is_different: false,
            tainted_dataflow: assessment.tainted_dataflow,
            is_compensation: false,
            scopes: principal.scopes.clone(),
        };
        (ctx, assessment)
    }

    /// Evaluates Rule-of-Two session + static DAG taint for a single pipeline step (`FLOW-008`).
    #[must_use]
    pub fn evaluate_pipeline_step(
        &self,
        principal: &Principal,
        context_id: impl Into<String>,
        step: &PipelineStepRiskInput,
        commit: bool,
    ) -> (AuthzContext, SessionRiskAssessment) {
        let has_t2 = step.step_trust == TrustTier::T2
            || step
                .ancestor_metadata
                .iter()
                .any(|(t, _)| *t == TrustTier::T2);
        let bound_t1_to_mutate = !matches!(step.side_effect, SideEffectLevel::None)
            && step.has_dataflow_binding
            && step
                .ancestor_metadata
                .iter()
                .any(|(t, _)| *t == TrustTier::T1);
        let accesses_sensitive =
            ActionRiskContribution::is_sensitive_classification(&step.step_classification)
                || step
                    .ancestor_metadata
                    .iter()
                    .any(|(_, c)| ActionRiskContribution::is_sensitive_classification(c));

        let contribution = ActionRiskContribution {
            ingests_untrusted: has_t2 || bound_t1_to_mutate,
            accesses_sensitive,
            side_effect: step.side_effect,
        };
        self.authz_context_for_principal(principal, context_id, contribution, commit)
    }
}

fn enforce_bounded_principal_capacity(
    map: &mut BTreeMap<PrincipalRiskKey, PrincipalEntry>,
    incoming_tenant: &TenantId,
    now_ms: i64,
    ttl_ms: i64,
    max_sessions: usize,
) {
    let cap = max_sessions.max(1);
    if map.len() < cap {
        return;
    }

    let expired_keys: Vec<PrincipalRiskKey> = map
        .iter()
        .filter(|(_, entry)| now_ms.saturating_sub(entry.last_updated_ms) >= ttl_ms)
        .map(|(k, _)| k.clone())
        .collect();
    for key in expired_keys {
        map.remove(&key);
    }

    while map.len() >= cap {
        let mut counts: BTreeMap<&TenantId, usize> = BTreeMap::new();
        for k in map.keys() {
            *counts.entry(&k.tenant).or_insert(0) += 1;
        }
        // Evict oldest non-latched entry from the largest tenant (breaking ties toward incoming_tenant)
        // so one tenant's flood cannot clear another tenant's latched high-risk principal (`INV-09`).
        let victim = map
            .iter()
            .filter(|(_, e)| !e.latched_high_risk)
            .min_by_key(|(k, e)| {
                let tenant_count = counts.get(&k.tenant).copied().unwrap_or(0);
                let tie_incoming = u8::from(&k.tenant != incoming_tenant);
                (
                    std::cmp::Reverse(tenant_count),
                    tie_incoming,
                    e.last_updated_ms,
                )
            })
            .or_else(|| {
                map.iter().min_by_key(|(k, e)| {
                    let tenant_count = counts.get(&k.tenant).copied().unwrap_or(0);
                    let tie_incoming = u8::from(&k.tenant != incoming_tenant);
                    (
                        std::cmp::Reverse(tenant_count),
                        tie_incoming,
                        e.last_updated_ms,
                    )
                })
            })
            .map(|(k, _)| k.clone());
        if let Some(oldest_key) = victim {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
}

fn enforce_bounded_capacity(
    map: &mut BTreeMap<SessionRiskKey, SessionEntry>,
    incoming_tenant: &TenantId,
    now_ms: i64,
    ttl_ms: i64,
    max_sessions: usize,
) {
    let cap = max_sessions.max(1);
    if map.len() < cap {
        return;
    }

    let expired_keys: Vec<SessionRiskKey> = map
        .iter()
        .filter(|(_, entry)| now_ms.saturating_sub(entry.last_updated_ms) >= ttl_ms)
        .map(|(k, _)| k.clone())
        .collect();
    for key in expired_keys {
        map.remove(&key);
    }

    while map.len() >= cap {
        let mut counts: BTreeMap<&TenantId, usize> = BTreeMap::new();
        for k in map.keys() {
            *counts.entry(&k.tenant).or_insert(0) += 1;
        }
        let victim = map
            .iter()
            .filter(|(_, e)| !e.flags.all_three())
            .min_by_key(|(k, e)| {
                let tenant_count = counts.get(&k.tenant).copied().unwrap_or(0);
                let tie_incoming = u8::from(&k.tenant != incoming_tenant);
                (
                    std::cmp::Reverse(tenant_count),
                    tie_incoming,
                    e.last_updated_ms,
                )
            })
            .or_else(|| {
                map.iter().min_by_key(|(k, e)| {
                    let tenant_count = counts.get(&k.tenant).copied().unwrap_or(0);
                    let tie_incoming = u8::from(&k.tenant != incoming_tenant);
                    (
                        std::cmp::Reverse(tenant_count),
                        tie_incoming,
                        e.last_updated_ms,
                    )
                })
            })
            .map(|(k, _)| k.clone());
        if let Some(oldest_key) = victim {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
}
