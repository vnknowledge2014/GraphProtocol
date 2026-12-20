//! Federated cross-node join planning, `FED-005` `T2` cross-trust exclusion, `FED-007`
//! batched `foreach` upstream call bounds, `FED-009` cost budgets, and `FED-012` single-hop
//! `gap.peer.subgraph_query` selection coalescing (`INV-01`, `INV-02`, `INV-06`, `INV-08`, `INV-18`).
//!
//! Strictly lock-free (`INV-02`) and ML-free (`ARC-002`). Keeps `PlanNode`, `Plan`, `Fetch`,
//! `PlanCost`, and `PlanConfig` 100% backwards-compatible with `gap-exec` and `gap-transport` by
//! lowering [`CoalescedSubgraphQuery`] cleanly to `PlanNode::Fetch("gap.peer.subgraph_query", ...)`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{BranchId, BranchUid};
use gap_core::joingraph::{JoinStatus, MAX_JOIN_DEPTH};
use gap_core::snapshot::{BranchDescriptor, BranchStatus, Snapshot, TrustTier};
use serde::{Deserialize, Serialize};

use crate::ir::{
    ArgValue, Fetch, JoinCardinality, JoinKeyPair, JoinNode, JoinPlanStrategy, Plan, PlanCost,
    PlanNode, Pushdown, SelectionField,
};
use crate::join::{
    JoinFieldPlanRequest, map_join_cardinality, plan_joins_for_fetch, select_join_strategy,
};
use crate::pushdown::{PushdownCapabilities, PushdownWarning, negotiate_pushdown};

/// Special operation name / annotation key for single-hop peer selection coalescing (`FED-012`).
pub const SUBGRAPH_QUERY_OPERATION: &str = "gap.peer.subgraph_query";

/// Default maximum federation hops (`INV-20`, `FED-009`).
pub const DEFAULT_FEDERATED_MAX_HOPS: u8 = 4;

/// Default maximum `foreach` batch size cap (`FED-007`).
pub const DEFAULT_FEDERATED_MAX_BATCH_CAP: u32 = 1_000;

/// Per-branch federated peer capability and generation metadata supplied alongside `&Snapshot`
/// (`FED-005`, `FED-012`, `INV-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerBranchMeta {
    /// Local gateway `BranchUid` mounting this peer branch.
    pub branch_uid: BranchUid,
    /// Local gateway `BranchId`.
    pub branch_id: BranchId,
    /// Remote peer's `node_id` (`gap.peer.node_id`).
    pub peer_node_id: String,
    /// Remote peer's local branch identifier (`gap.peer.branch_id`).
    pub peer_branch_id: String,
    /// Pinned 64-hex `spec_hash` / `desc_hash` expected on the peer (`INV-08`).
    pub peer_spec_hash: String,
    /// Pinned snapshot generation reported by the peer (`INV-01`).
    pub peer_snapshot_generation: u64,
    /// Whether the peer advertised `gap.peer.subgraph_query = "true"` (`FED-012`).
    pub supports_subgraph_query: bool,
    /// Optional mapping from composed operation name -> peer's unprefixed remote operation name.
    pub remote_operations: BTreeMap<String, String>,
}

/// Immutable index of peer branch metadata keyed by [`BranchUid`] (`INV-02`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilityIndex {
    branches: BTreeMap<BranchUid, PeerBranchMeta>,
}

impl PeerCapabilityIndex {
    /// Creates an empty [`PeerCapabilityIndex`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates metadata for a mounted peer branch.
    pub fn insert(&mut self, meta: PeerBranchMeta) {
        self.branches.insert(meta.branch_uid, meta);
    }

    /// Looks up peer metadata by [`BranchUid`].
    #[must_use]
    pub fn get(&self, branch_uid: BranchUid) -> Option<&PeerBranchMeta> {
        self.branches.get(&branch_uid)
    }

    /// Returns `true` if no peer branches are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.branches.is_empty()
    }
}

impl FromIterator<PeerBranchMeta> for PeerCapabilityIndex {
    fn from_iter<T: IntoIterator<Item = PeerBranchMeta>>(iter: T) -> Self {
        let mut out = Self::new();
        for item in iter {
            out.insert(item);
        }
        out
    }
}

/// Cost, batch, and hop bounds enforced during federated join planning (`FED-007`, `FED-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedPlanLimits {
    /// Hard `GQL-041` cost unit ceiling (`10_000` default).
    pub max_cost_units: u32,
    /// Optional caller `@budget(costUnits: ...)` / request cost cap (`RUN-005`).
    pub request_budget_cost_units: Option<u32>,
    /// Maximum `foreach` batch size cap (`1_000` default).
    pub max_batch_size_cap: u32,
    /// Maximum federation hops (`4` default, `INV-20`).
    pub max_hops: u8,
}

impl Default for FederatedPlanLimits {
    fn default() -> Self {
        Self {
            max_cost_units: 10_000,
            request_budget_cost_units: None,
            max_batch_size_cap: DEFAULT_FEDERATED_MAX_BATCH_CAP,
            max_hops: DEFAULT_FEDERATED_MAX_HOPS,
        }
    }
}

/// Single `@join` target included inside a coalesced [`CoalescedSubgraphQuery`] (`FED-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedJoinTarget {
    /// Active join edge identifier.
    pub edge_id: String,
    /// Source GraphQL object type hosting the join field.
    pub source_type: String,
    /// Synthesized join field name.
    pub field_name: String,
    /// Effective GraphQL response key.
    pub response_key: String,
    /// Mounted target branch slug.
    pub target_branch: BranchId,
    /// Mounted target branch UID.
    pub target_branch_uid: BranchUid,
    /// Composed target operation name.
    pub target_operation: String,
    /// Remote peer's local operation name.
    pub remote_operation: String,
    /// Join key bindings (`from` -> `to`).
    pub keys: Vec<JoinKeyPair>,
    /// Join cardinality.
    pub cardinality: JoinCardinality,
    /// Selected batching strategy (`INV-18`).
    pub strategy: JoinPlanStrategy,
    /// Forwarded arguments for the target operation.
    pub arguments: BTreeMap<String, ArgValue>,
    /// Projected child fields.
    pub selection: Vec<SelectionField>,
    /// Negotiated pushdowns.
    pub pushdown: Pushdown,
    /// Advertised `OperationDescriptor.cost.weight` (`FED-009`).
    pub cost_weight: u32,
    /// Pinned peer `spec_hash` (`INV-08`).
    pub peer_spec_hash: String,
}

/// Single-hop coalesced multi-branch query targeting one peer GAP node `P` (`FED-012`, `INV-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedSubgraphQuery {
    /// Target peer `node_id`.
    pub peer_node_id: String,
    /// Aggregator snapshot generation pinned for this plan (`INV-01`).
    pub aggregator_snapshot_generation: u64,
    /// Unified peer snapshot generation pinned across all coalesced branches on `P` (`INV-01`).
    pub pinned_peer_generation: u64,
    /// Pinned `spec_hash` per coalesced branch on `P`.
    pub pinned_peer_spec_hashes: BTreeMap<BranchUid, String>,
    /// Optional LHS fetch if LHS also resides on `P`.
    pub coalesced_lhs: Option<Fetch>,
    /// Coalesced `@join` targets hosted on `P`.
    pub coalesced_joins: Vec<CoalescedJoinTarget>,
    /// Minimum supported `max_batch_size` across coalesced branches.
    pub max_batch_size: u32,
    /// Total planned cost units across this coalesced subgraph call (`FED-009`).
    pub total_cost_units: u64,
    /// Round trips without coalescing (`1 + joins`).
    pub uncoalesced_round_trips: usize,
    /// Round trips with coalescing (`1` if LHS on `P`, else `2`).
    pub coalesced_round_trips: usize,
}

impl CoalescedSubgraphQuery {
    /// Lowers this coalesced peer subgraph query into a backwards-compatible [`Fetch`] targeting
    /// [`SUBGRAPH_QUERY_OPERATION`] (`"gap.peer.subgraph_query"`), preserving deterministic
    /// key ordering for `plan_hash` and `PlanCache` (`FED-012`, `RUN-013`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if neither `coalesced_lhs` nor `coalesced_joins` contains a target branch.
    pub fn to_fetch(&self) -> GapResult<Fetch> {
        let anchor_branch = self
            .coalesced_lhs
            .as_ref()
            .map(|f| (f.branch.clone(), f.branch_uid))
            .or_else(|| {
                self.coalesced_joins
                    .first()
                    .map(|j| (j.target_branch.clone(), j.target_branch_uid))
            })
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "coalesced subgraph query for peer `{}` contains no LHS fetch or join targets",
                        self.peer_node_id
                    ),
                )
            })?;

        let mut args = BTreeMap::new();
        args.insert(
            "peer_node_id".to_owned(),
            ArgValue::Literal(serde_json::Value::String(self.peer_node_id.clone())),
        );
        args.insert(
            "pinned_peer_generation".to_owned(),
            ArgValue::Literal(serde_json::json!(self.pinned_peer_generation)),
        );
        let hashes_obj: serde_json::Map<String, serde_json::Value> = self
            .pinned_peer_spec_hashes
            .iter()
            .map(|(uid, h)| (uid.to_string(), serde_json::Value::String(h.clone())))
            .collect();
        args.insert(
            "pinned_peer_spec_hashes".to_owned(),
            ArgValue::Literal(serde_json::Value::Object(hashes_obj)),
        );
        if let Some(ref lhs) = self.coalesced_lhs {
            args.insert(
                "lhs_operation".to_owned(),
                ArgValue::Literal(serde_json::Value::String(lhs.operation.clone())),
            );
            args.insert(
                "lhs_arguments".to_owned(),
                ArgValue::Object(lhs.arguments.clone()),
            );
            let lhs_dirs_val = serde_json::to_value(&lhs.directives).map_err(|err| {
                GapError::new(
                    ErrorCode::Internal,
                    format!("failed to serialize coalesced lhs_directives: {err}"),
                )
            })?;
            args.insert("lhs_directives".to_owned(), ArgValue::Literal(lhs_dirs_val));
            let lhs_pushdown_val = serde_json::to_value(&lhs.pushdown).map_err(|err| {
                GapError::new(
                    ErrorCode::Internal,
                    format!("failed to serialize coalesced lhs_pushdown: {err}"),
                )
            })?;
            args.insert(
                "lhs_pushdown".to_owned(),
                ArgValue::Literal(lhs_pushdown_val),
            );
        }
        let mut sub_vals: Vec<ArgValue> = Vec::with_capacity(self.coalesced_joins.len());
        for j in &self.coalesced_joins {
            let val = serde_json::to_value(j).map_err(|err| {
                GapError::new(
                    ErrorCode::Internal,
                    format!(
                        "failed to serialize coalesced subquery `{}`: {err}",
                        j.edge_id
                    ),
                )
            })?;
            let mut obj_map = BTreeMap::new();
            if let serde_json::Value::Object(json_map) = val {
                for (k, v) in json_map {
                    if k == "arguments" {
                        obj_map.insert(k, ArgValue::Object(j.arguments.clone()));
                    } else {
                        obj_map.insert(k, ArgValue::Literal(v));
                    }
                }
            } else {
                obj_map.insert("raw".to_owned(), ArgValue::Literal(val));
                obj_map.insert(
                    "arguments".to_owned(),
                    ArgValue::Object(j.arguments.clone()),
                );
            }
            sub_vals.push(ArgValue::Object(obj_map));
        }
        args.insert("subqueries".to_owned(), ArgValue::List(sub_vals));

        let selection = self
            .coalesced_lhs
            .as_ref()
            .map(|f| f.selection.clone())
            .unwrap_or_else(|| {
                self.coalesced_joins
                    .iter()
                    .flat_map(|j| j.selection.clone())
                    .collect()
            });

        let response_key = self
            .coalesced_lhs
            .as_ref()
            .map_or_else(|| "subgraph".to_owned(), |f| f.response_key.clone());

        let directives = self
            .coalesced_lhs
            .as_ref()
            .map(|f| f.directives.clone())
            .unwrap_or_default();
        let pushdown = self
            .coalesced_lhs
            .as_ref()
            .map(|f| f.pushdown.clone())
            .unwrap_or_default();

        Ok(Fetch {
            branch: anchor_branch.0,
            branch_uid: anchor_branch.1,
            operation: SUBGRAPH_QUERY_OPERATION.to_owned(),
            arguments: args,
            selection,
            response_key,
            directives,
            pushdown,
        })
    }
}

/// Complete federated join plan pairing the effective `PlanNode` with a guaranteed non-coalesced
/// fallback plan (`FED-005`, `FED-007`, `FED-009`, `FED-012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedJoinPlan {
    /// Effective root node (uses [`CoalescedSubgraphQuery::to_fetch`] when coalesced, else `fallback_plan`).
    pub node: PlanNode,
    /// Standard uncoalesced `PlanNode::Join` tree for fallback compatibility (`FED-012`).
    pub fallback_plan: PlanNode,
    /// Coalesced single-hop peer queries (empty when `used_coalescing == false`).
    pub coalesced_queries: Vec<CoalescedSubgraphQuery>,
    /// `true` iff single-hop `gap.peer.subgraph_query` coalescing fired (`FED-012`).
    pub used_coalescing: bool,
    /// Total planned `GQL-041` cost units (`FED-009`).
    pub total_cost_units: u64,
    /// Worst-case upstream calls across the plan (`INV-18`, `FED-007`).
    pub upstream_calls_worst_case: usize,
    /// Bounded pushdown fallback warnings.
    pub pushdown_warnings: Vec<PushdownWarning>,
}

impl FederatedJoinPlan {
    /// Wraps [`Self::node`] into a full [`Plan`] pinned to `snapshot` (`INV-01`).
    #[must_use]
    pub fn into_plan(
        &self,
        snapshot: &Snapshot,
        operation_name: Option<String>,
        effective_budget: Option<u64>,
    ) -> Plan {
        let mut branches: BTreeSet<BranchId> = BTreeSet::new();
        collect_branches_from_node(&self.node, &mut branches);
        Plan {
            root: self.node.clone(),
            operation_name,
            cost: PlanCost {
                planned_cost: self.total_cost_units,
                effective_budget,
                warnings: self
                    .pushdown_warnings
                    .iter()
                    .map(|w| w.detail.clone())
                    .collect(),
            },
            branches: branches.into_iter().collect(),
            policy_version: snapshot.policy_version,
        }
    }
}

fn collect_branches_from_node(node: &PlanNode, out: &mut BTreeSet<BranchId>) {
    match node {
        PlanNode::Fetch(f) => {
            out.insert(f.branch.clone());
            if f.operation == SUBGRAPH_QUERY_OPERATION
                && let Some(ArgValue::List(subqueries)) = f.arguments.get("subqueries")
            {
                for sq in subqueries {
                    if let ArgValue::Object(map) = sq
                        && let Some(ArgValue::Literal(serde_json::Value::String(b))) =
                            map.get("target_branch")
                        && let Ok(bid) = BranchId::new(b)
                    {
                        out.insert(bid);
                    }
                }
            }
        }
        PlanNode::Parallel { nodes } | PlanNode::Sequence { nodes } => {
            for n in nodes {
                collect_branches_from_node(n, out);
            }
        }
        PlanNode::Flatten { child, .. } => collect_branches_from_node(child, out),
        PlanNode::Join(j) => {
            collect_branches_from_node(&j.lhs, out);
            collect_branches_from_node(&j.rhs, out);
        }
        PlanNode::Mutate(m) => {
            out.insert(m.branch.clone());
        }
        PlanNode::Gate(g) => {
            collect_branches_from_node(&g.child, out);
        }
        PlanNode::DataflowPipeline(p) => {
            for wave in &p.waves {
                for step in &wave.steps {
                    out.insert(step.branch.clone());
                    collect_branches_from_node(&step.node, out);
                }
            }
        }
        PlanNode::DataflowBind(b) => {
            collect_branches_from_node(&b.child, out);
        }
        PlanNode::BatchBind(b) => {
            out.insert(b.target_branch.clone());
            collect_branches_from_node(&b.child, out);
        }
        PlanNode::Traverse(_) => {}
    }
}

fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn find_branch_and_op_cost(
    snapshot: &Snapshot,
    branch_uid: BranchUid,
    op_name: &str,
) -> Option<(u32, u32)> {
    let branch = snapshot.branches.get(&branch_uid)?;
    branch
        .operations
        .iter()
        .find(|op| op.id.name() == op_name || op.id.as_str() == op_name)
        .map(|op| (op.cost.weight.max(1), op.cost.per_key_weight.max(1)))
}

fn verify_peer_spec_hash(
    branch: &BranchDescriptor,
    peer_index: &PeerCapabilityIndex,
) -> GapResult<String> {
    if branch.spec_hash == [0u8; 32] {
        return Err(GapError::new(
            ErrorCode::BranchDrift,
            format!(
                "branch `{}` carries unset zero spec_hash (fail-closed, INV-08)",
                branch.id
            ),
        ));
    }
    let branch_hex = hex_32(&branch.spec_hash);
    if let Some(meta) = peer_index.get(branch.uid) {
        if meta.peer_spec_hash.is_empty() {
            return Err(GapError::new(
                ErrorCode::BranchDrift,
                format!(
                    "peer branch `{}` is missing pinned peer_spec_hash (fail-closed, INV-08)",
                    branch.id
                ),
            ));
        }
        if meta.peer_spec_hash != branch_hex {
            return Err(GapError::new(
                ErrorCode::BranchDrift,
                format!(
                    "peer branch `{}` spec_hash drift detected (`{}` != `{}`)",
                    branch.id, meta.peer_spec_hash, branch_hex
                ),
            ));
        }
        return Ok(meta.peer_spec_hash.clone());
    }
    Ok(branch_hex)
}

/// Computes `ceil(unique_keys / effective_batch_size)` upstream RPC calls (`FED-007`, `INV-18`).
///
/// # Errors
///
/// Returns [`ErrorCode::JoinNotBatchable`] if `branch_max_batch_size == 0` or `plan_max_batch == 0`.
pub fn expected_upstream_calls(
    unique_keys: usize,
    branch_max_batch_size: u32,
    plan_max_batch: u32,
) -> GapResult<usize> {
    if branch_max_batch_size == 0 || plan_max_batch == 0 {
        return Err(GapError::new(
            ErrorCode::JoinNotBatchable,
            "target branch does not support batched foreach execution (max_batch_size == 0)",
        ));
    }
    if unique_keys == 0 {
        return Ok(0);
    }
    let eff = usize::try_from(branch_max_batch_size.min(plan_max_batch))
        .unwrap_or(usize::MAX)
        .max(1);
    Ok(unique_keys.div_ceil(eff))
}

/// Decrements `budget_units` by `planned_cost`, failing closed with [`ErrorCode::BudgetExceeded`]
/// if `planned_cost > budget_units` (`FED-009`, `RUN-005`).
///
/// # Errors
///
/// Returns [`ErrorCode::BudgetExceeded`] when `planned_cost` exceeds `budget_units`.
pub fn compute_federated_remaining_cost(budget_units: u32, planned_cost: u64) -> GapResult<u32> {
    if planned_cost > u64::from(budget_units) {
        return Err(GapError::new(
            ErrorCode::BudgetExceeded,
            format!("planned federated cost {planned_cost} exceeds budget {budget_units}"),
        ));
    }
    Ok(budget_units - (planned_cost as u32))
}

/// Plans cross-node federated `@join`s over `lhs`, enforcing `INV-06`, `FED-005` (`T2` cross-trust
/// exclusion + `spec_hash` drift), `FED-007` batch ceilings, `FED-009` `GQL-041` cost budgets,
/// `INV-01` peer generation alignment, and optional `FED-012` single-hop `gap.peer.subgraph_query`
/// coalescing.
///
/// # Errors
///
/// Propagates validation, `INV-06`, `INV-18`, `Forbidden` (`T2` cross-trust), `BranchDrift`,
/// `ComplexityExceeded`, and `BudgetExceeded` errors cleanly before execution.
pub fn plan_federated_joins(
    lhs: Fetch,
    snapshot: &Snapshot,
    requests: &[JoinFieldPlanRequest],
    peer_index: &PeerCapabilityIndex,
    limits: &FederatedPlanLimits,
    estimated_lhs_rows: u64,
) -> GapResult<FederatedJoinPlan> {
    if limits.max_hops == 0 || limits.max_hops > MAX_JOIN_DEPTH {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "invalid FederatedPlanLimits.max_hops={} (must be 1..={MAX_JOIN_DEPTH})",
                limits.max_hops
            ),
        ));
    }
    for req in requests {
        if req.current_depth == 0 || req.current_depth > limits.max_hops {
            return Err(GapError::new(
                ErrorCode::DepthExceeded,
                format!(
                    "federated join `{}.{}` depth {} violates max_hops {} (INV-20, FED-009)",
                    req.source_type, req.field_name, req.current_depth, limits.max_hops
                ),
            ));
        }
    }

    let fallback_planned = plan_joins_for_fetch(PlanNode::Fetch(lhs.clone()), snapshot, requests)?;
    let fallback_plan = fallback_planned.node;
    let pushdown_warnings = fallback_planned.pushdown_warnings;

    let lhs_branch = snapshot.branches.get(&lhs.branch_uid).ok_or_else(|| {
        GapError::new(
            ErrorCode::BranchUnavailable,
            format!("LHS branch `{}` not found in snapshot", lhs.branch),
        )
    })?;
    let lhs_spec_hash = verify_peer_spec_hash(lhs_branch, peer_index)?;
    let (lhs_weight, _) =
        find_branch_and_op_cost(snapshot, lhs.branch_uid, &lhs.operation).unwrap_or((1, 1));
    let mut total_cost_units = u64::from(lhs_weight);
    let mut worst_case_calls: usize = 1;

    let mut ordered: Vec<&JoinFieldPlanRequest> = requests.iter().collect();
    ordered.sort_by(|a, b| {
        (&a.source_type, &a.field_name, &a.response_key).cmp(&(
            &b.source_type,
            &b.field_name,
            &b.response_key,
        ))
    });

    struct ResolvedTarget {
        req_depth: u8,
        target: CoalescedJoinTarget,
        requested_pushdown: crate::pushdown::RequestedPushdown,
        target_status: BranchStatus,
        target_trust: TrustTier,
        target_foreach: bool,
        target_max_batch: u32,
        peer_meta: Option<PeerBranchMeta>,
    }

    let mut resolved = Vec::with_capacity(ordered.len());
    let rows_factor = estimated_lhs_rows.max(1);

    for req in ordered {
        let edge = snapshot
            .joins
            .lookup(&req.source_type, &req.field_name)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::UnknownField,
                    format!(
                        "no ACTIVE join edge registered for `{}.{}`",
                        req.source_type, req.field_name
                    ),
                )
            })?;
        if edge.status != JoinStatus::Active {
            return Err(GapError::new(
                ErrorCode::UnknownField,
                format!("join edge `{}` is not ACTIVE", edge.id),
            ));
        }

        let rhs_branch_id = edge.target_operation.branch();
        let rhs_branch = snapshot
            .branches
            .values()
            .find(|b| b.id == rhs_branch_id)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::BranchUnavailable,
                    format!("target branch `{rhs_branch_id}` missing from snapshot"),
                )
            })?;

        // FED-005: T2 branches are excluded from cross-trust joins.
        if lhs_branch.trust != rhs_branch.trust
            && (lhs_branch.trust == TrustTier::T2 || rhs_branch.trust == TrustTier::T2)
        {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                format!(
                    "cross-trust join `{}.{}` involving T2 branch (`{}` -> `{}`) is forbidden (FED-005)",
                    req.source_type, req.field_name, lhs_branch.id, rhs_branch.id
                ),
            ));
        }

        let rhs_spec_hash = verify_peer_spec_hash(rhs_branch, peer_index)?;
        let strategy = select_join_strategy(edge, rhs_branch)?;
        let cardinality = map_join_cardinality(edge.cardinality)?;
        let caps = PushdownCapabilities::from_snapshot_capabilities(&rhs_branch.capabilities);
        let negotiated = negotiate_pushdown(&req.pushdown, &caps)?;

        let target_op_name = edge.target_operation.name().to_owned();
        let (rhs_weight, rhs_per_key) =
            find_branch_and_op_cost(snapshot, rhs_branch.uid, &target_op_name).unwrap_or((1, 1));
        let edge_cost = u64::from(rhs_weight)
            .saturating_add(u64::from(rhs_per_key).saturating_mul(rows_factor));
        total_cost_units = total_cost_units.saturating_add(edge_cost);

        let batch_calls = expected_upstream_calls(
            usize::try_from(rows_factor).unwrap_or(usize::MAX),
            rhs_branch.limits.max_batch_size,
            limits.max_batch_size_cap,
        )?;
        worst_case_calls = worst_case_calls.saturating_add(batch_calls);

        let peer_meta = peer_index.get(rhs_branch.uid).cloned();
        let remote_operation = peer_meta
            .as_ref()
            .and_then(|m| m.remote_operations.get(&target_op_name).cloned())
            .unwrap_or_else(|| target_op_name.clone());

        let keys: Vec<JoinKeyPair> = edge
            .keys
            .iter()
            .map(|k| JoinKeyPair {
                from: k.source_field.clone(),
                to: k.target_argument.clone(),
            })
            .collect();

        resolved.push(ResolvedTarget {
            req_depth: req.current_depth,
            target: CoalescedJoinTarget {
                edge_id: edge.id.clone(),
                source_type: req.source_type.clone(),
                field_name: req.field_name.clone(),
                response_key: req.response_key.clone(),
                target_branch: rhs_branch.id.clone(),
                target_branch_uid: rhs_branch.uid,
                target_operation: target_op_name,
                remote_operation,
                keys,
                cardinality,
                strategy,
                arguments: req.arguments.clone(),
                selection: req.selection.clone(),
                pushdown: negotiated.remote,
                cost_weight: rhs_weight,
                peer_spec_hash: rhs_spec_hash,
            },
            requested_pushdown: req.pushdown.clone(),
            target_status: rhs_branch.status,
            target_trust: rhs_branch.trust,
            target_foreach: rhs_branch.capabilities.foreach_batch,
            target_max_batch: rhs_branch.limits.max_batch_size,
            peer_meta,
        });
    }

    if total_cost_units > u64::from(limits.max_cost_units) {
        return Err(GapError::new(
            ErrorCode::ComplexityExceeded,
            format!(
                "federated plan cost {total_cost_units} exceeds max_cost_units {} (GQL-041, FED-009)",
                limits.max_cost_units
            ),
        ));
    }
    if let Some(budget) = limits.request_budget_cost_units {
        let _ = compute_federated_remaining_cost(budget, total_cost_units)?;
    }

    // INV-01: Conflicting snapshot generations across branches of the same peer P fail closed
    // across ALL join depths (not only depth == 1).
    let lhs_peer = peer_index.get(lhs.branch_uid);
    let mut all_peer_generations: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    if let Some(lhs_m) = lhs_peer {
        all_peer_generations
            .entry(lhs_m.peer_node_id.as_str())
            .or_default()
            .insert(lhs_m.peer_snapshot_generation);
    }
    for item in &resolved {
        if let Some(ref meta) = item.peer_meta {
            all_peer_generations
                .entry(meta.peer_node_id.as_str())
                .or_default()
                .insert(meta.peer_snapshot_generation);
        }
    }
    for (peer_node_id, generations) in all_peer_generations {
        if generations.len() > 1 {
            return Err(GapError::new(
                ErrorCode::BranchDrift,
                format!(
                    "peer `{peer_node_id}` reported diverging snapshot generations {generations:?} across branches (INV-01)"
                ),
            ));
        }
    }

    // Group single-hop targets by peer_node_id for FED-012 coalescing.
    let mut by_peer: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, item) in resolved.iter().enumerate() {
        if item.req_depth == 1
            && let Some(ref meta) = item.peer_meta
        {
            by_peer
                .entry(meta.peer_node_id.clone())
                .or_default()
                .push(idx);
        }
    }

    let mut coalesced_queries = Vec::new();
    let mut coalesced_indices = BTreeSet::new();
    let mut lhs_coalesced_into_peer: Option<String> = None;

    for (peer_node_id, target_indices) in &by_peer {
        let lhs_on_same_peer = lhs_peer
            .filter(|m| &m.peer_node_id == peer_node_id)
            .filter(|_| {
                lhs_branch.status == BranchStatus::Active
                    && lhs_branch.capabilities.foreach_batch
                    && lhs_branch.limits.max_batch_size > 0
            });

        let mut distinct_branches: BTreeSet<BranchUid> = BTreeSet::new();
        let mut generations: BTreeSet<u64> = BTreeSet::new();
        let mut spec_hashes: BTreeMap<BranchUid, String> = BTreeMap::new();
        let mut eligible = true;
        let mut min_batch = limits.max_batch_size_cap;
        let mut group_cost: u64 = 0;

        if let Some(lhs_m) = lhs_on_same_peer {
            if !lhs_m.supports_subgraph_query {
                eligible = false;
            }
            distinct_branches.insert(lhs_m.branch_uid);
            generations.insert(lhs_m.peer_snapshot_generation);
            spec_hashes.insert(lhs_m.branch_uid, lhs_spec_hash.clone());
            min_batch = min_batch.min(lhs_branch.limits.max_batch_size);
            group_cost = group_cost.saturating_add(u64::from(lhs_weight));
        }

        for &idx in target_indices {
            let item = &resolved[idx];
            let Some(ref meta) = item.peer_meta else {
                eligible = false;
                break;
            };
            if !meta.supports_subgraph_query
                || item.target_status != BranchStatus::Active
                || !item.target_foreach
                || item.target_max_batch == 0
                || item.target_trust != lhs_branch.trust
            {
                eligible = false;
                break;
            }
            distinct_branches.insert(meta.branch_uid);
            generations.insert(meta.peer_snapshot_generation);
            spec_hashes.insert(meta.branch_uid, item.target.peer_spec_hash.clone());
            min_batch = min_batch.min(item.target_max_batch);
            group_cost = group_cost.saturating_add(u64::from(item.target.cost_weight));
        }

        // INV-01: Conflicting snapshot generations across branches of the same peer P fail closed.
        if generations.len() > 1 {
            return Err(GapError::new(
                ErrorCode::BranchDrift,
                format!(
                    "peer `{peer_node_id}` reported diverging snapshot generations {generations:?} across branches (INV-01)"
                ),
            ));
        }

        if !eligible || distinct_branches.len() < 2 {
            continue;
        }

        let pinned_peer_generation = generations.into_iter().next().unwrap_or(0);
        let coalesced_lhs = if lhs_on_same_peer.is_some() {
            lhs_coalesced_into_peer = Some(peer_node_id.clone());
            Some(lhs.clone())
        } else {
            None
        };
        let joins_in_group: Vec<CoalescedJoinTarget> = target_indices
            .iter()
            .map(|&idx| {
                coalesced_indices.insert(idx);
                resolved[idx].target.clone()
            })
            .collect();

        let uncoalesced_round_trips = if coalesced_lhs.is_some() {
            1 + joins_in_group.len()
        } else {
            joins_in_group.len()
        };
        let coalesced_round_trips = 1;

        coalesced_queries.push(CoalescedSubgraphQuery {
            peer_node_id: peer_node_id.clone(),
            aggregator_snapshot_generation: snapshot.generation,
            pinned_peer_generation,
            pinned_peer_spec_hashes: spec_hashes,
            coalesced_lhs,
            coalesced_joins: joins_in_group,
            max_batch_size: min_batch.max(1),
            total_cost_units: group_cost,
            uncoalesced_round_trips,
            coalesced_round_trips,
        });
    }

    let used_coalescing = !coalesced_queries.is_empty();
    let node = if !used_coalescing {
        fallback_plan.clone()
    } else {
        let mut base = if let Some(ref lhs_peer_id) = lhs_coalesced_into_peer
            && let Some(lhs_cq) = coalesced_queries
                .iter()
                .find(|cq| &cq.peer_node_id == lhs_peer_id)
        {
            PlanNode::Fetch(lhs_cq.to_fetch()?)
        } else {
            PlanNode::Fetch(lhs)
        };

        for cq in &coalesced_queries {
            if lhs_coalesced_into_peer.as_deref() == Some(cq.peer_node_id.as_str()) {
                continue;
            }
            let mut seen_keys = BTreeSet::new();
            let mut coalesced_keys = Vec::new();
            for j in &cq.coalesced_joins {
                for k in &j.keys {
                    if seen_keys.insert((k.from.clone(), k.to.clone())) {
                        coalesced_keys.push(k.clone());
                    }
                }
            }
            let coalesced_cardinality = if cq
                .coalesced_joins
                .iter()
                .all(|j| j.cardinality == JoinCardinality::OneToOne)
            {
                JoinCardinality::OneToOne
            } else if cq
                .coalesced_joins
                .iter()
                .all(|j| j.cardinality == JoinCardinality::ManyToOne)
            {
                JoinCardinality::ManyToOne
            } else {
                JoinCardinality::OneToMany
            };
            base = PlanNode::Join(Box::new(JoinNode {
                lhs: base,
                rhs: PlanNode::Fetch(cq.to_fetch()?),
                keys: coalesced_keys,
                cardinality: coalesced_cardinality,
                strategy: JoinPlanStrategy::ForeachBatch,
            }));
        }
        let remaining_requests: Vec<JoinFieldPlanRequest> = resolved
            .iter()
            .enumerate()
            .filter(|(idx, _)| !coalesced_indices.contains(idx))
            .map(|(_, r)| JoinFieldPlanRequest {
                source_type: r.target.source_type.clone(),
                field_name: r.target.field_name.clone(),
                response_key: r.target.response_key.clone(),
                selection: r.target.selection.clone(),
                arguments: r.target.arguments.clone(),
                pushdown: r.requested_pushdown.clone(),
                current_depth: r.req_depth,
            })
            .collect();
        if !remaining_requests.is_empty() {
            base = plan_joins_for_fetch(base, snapshot, &remaining_requests)?.node;
        }
        base
    };

    Ok(FederatedJoinPlan {
        node,
        fallback_plan,
        coalesced_queries,
        used_coalescing,
        total_cost_units,
        upstream_calls_worst_case: worst_case_calls,
        pushdown_warnings,
    })
}
