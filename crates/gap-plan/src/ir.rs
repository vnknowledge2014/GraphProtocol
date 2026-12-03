//! Execution plan intermediate representation (`RUN-010`, `RUN-013`, `RUN-014`) and deterministic
//! `plan_hash` digest.

use std::collections::BTreeMap;

use gap_core::ids::{ApprovalId, BranchId, BranchUid, OperationId};
use gap_core::snapshot::{BranchStatus, OpKind, SideEffect, TrustTier};
use gap_ql::{CostEstimate, MissingBindingPolicy, PointerSegment};
use serde::{Deserialize, Serialize};

/// Static `GQL-041` query cost attached to a compiled [`Plan`] (`RUN-005`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCost {
    /// Total planned cost units across the selected operation (`GQL-041`).
    pub planned_cost: u64,
    /// Optional effective caller cost budget (`@budget(costUnits:)` or request budget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_budget: Option<u64>,
    /// Non-fatal cost warnings (e.g. list-size clamps or defaults).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl From<CostEstimate> for PlanCost {
    fn from(estimate: CostEstimate) -> Self {
        Self {
            planned_cost: estimate.planned_cost,
            effective_budget: estimate.effective_budget,
            warnings: estimate.warnings,
        }
    }
}

/// Variable-independent argument value inside a [`Fetch`] or [`SelectionDirective`] (`Brief §3.2`).
///
/// Variable values are bound at execution time rather than embedded in the plan so that one cached
/// [`Plan`] serves every variable map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ArgValue {
    /// Variable-free GraphQL literal value (`Int`, `Float`, `String`, `Boolean`, `Null`, `Enum`,
    /// or variable-free `List`/`Object`).
    Literal(serde_json::Value),
    /// Reference to a GraphQL operation variable `$name` bound at execution time.
    Variable(String),
    /// Composite list argument containing at least one nested variable reference.
    List(Vec<ArgValue>),
    /// Composite input-object argument containing at least one nested variable reference.
    Object(BTreeMap<String, ArgValue>),
}

/// Executable conditional directive (`@skip` or `@include`) preserved on a [`SelectionField`] so
/// cached plans remain variable-independent (`Brief §3.2`, `Brief §4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionDirective {
    /// Conditional directive name (`"skip"` or `"include"`).
    pub name: String,
    /// Variable-independent `if` condition (`ArgValue::Literal(Bool)` or `ArgValue::Variable`).
    pub if_arg: ArgValue,
}

/// Projected GraphQL field in a [`Fetch`] selection tree (`Brief §3.2`).
///
/// Named fragment spreads and inline fragments are flattened in document order, `__typename` is
/// preserved, and `@skip`/`@include` directives are kept on [`Self::directives`] for execution-time
/// evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionField {
    /// GraphQL field name on the enclosing type (or `"__typename"`).
    pub name: String,
    /// Optional GraphQL field alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Optional fragment `type_condition` (`... on ConcreteType`) when narrowed from an
    /// `Interface` or `Union` parent type (`SEC-021`, `FLOW-007`, `RUN-061`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_condition: Option<String>,
    /// Conditional `@skip` / `@include` directives attached to this field (or inherited from an
    /// enclosing fragment spread / inline fragment).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directives: Vec<SelectionDirective>,
    /// Nested projected fields in GraphQL document order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<SelectionField>,
}

impl SelectionField {
    /// Constructs a leaf [`SelectionField`] with no alias, directives, or children.
    #[must_use]
    pub fn leaf(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            alias: None,
            type_condition: None,
            directives: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Effective GraphQL response key (`alias` if present, otherwise `name`).
    #[must_use]
    pub fn response_key(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
}

/// Optional remote limit, ordering, and filter pushdown hints attached to a [`Fetch`] (`RUN-012`).
///
/// Declared in `WP-M1-06`; populated once `gap_core::snapshot::Capabilities` advertises pagination
/// and ordering flags (`WP-M3-02`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pushdown {
    /// Row/item limit pushed to the branch (`RUN-012`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Remote ordering clauses pushed to the branch (`RUN-012`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order_by: Vec<String>,
    /// Remote filter predicate pushed to the branch (`RUN-012`, `NGC-023`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<serde_json::Value>,
}

impl Pushdown {
    /// Returns `true` when no limit, ordering, or predicate pushdown is active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.limit.is_none() && self.order_by.is_empty() && self.predicate.is_none()
    }
}

/// Single root-field or entity fetch against one owning branch (`RUN-010`, `RUN-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fetch {
    /// Human-readable owning branch slug (`RUN-011`).
    pub branch: BranchId,
    /// Generation-stable owning branch UUIDv7 (`RUN-011`).
    pub branch_uid: BranchUid,
    /// Branch operation name matching the root field (`<name>` of `<branch>.<name>`).
    pub operation: String,
    /// Variable-independent argument map sorted by argument name.
    pub arguments: BTreeMap<String, ArgValue>,
    /// Projected subselection tree in GraphQL document order.
    pub selection: Vec<SelectionField>,
    /// Top-level GraphQL response key (`alias` if present, otherwise `operation`).
    pub response_key: String,
    /// Conditional `@skip` / `@include` directives attached to this root field (or inherited from
    /// an enclosing root fragment).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directives: Vec<SelectionDirective>,
    /// Optional remote pushdown hints (`RUN-012`).
    pub pushdown: Pushdown,
}

/// Pair of LHS -> RHS field names in a cross-branch `@join` (`RUN-020`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinKeyPair {
    /// Field path extracted from the LHS row.
    pub from: String,
    /// Argument/key name supplied to the RHS operation.
    pub to: String,
}

/// Declared `@join` cardinality (`spec/02-gap-ql.md` §5, `RUN-021`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JoinCardinality {
    /// At most one RHS entity per LHS row (`ONE_TO_ONE`).
    OneToOne,
    /// Many LHS rows reference at most one RHS entity (`MANY_TO_ONE`).
    ManyToOne,
    /// Ordered list of RHS entities per LHS row (`ONE_TO_MANY`).
    OneToMany,
}

/// Declared `@join` execution strategy (`spec/02-gap-ql.md` §5, `RUN-027`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JoinPlanStrategy {
    /// Batched `foreach` lookup on unique non-null LHS keys (`FOREACH_BATCH`).
    ForeachBatch,
    /// Filter-driven RHS key pre-fetch (`REMOTE_PREDICATE`).
    RemotePredicate,
}

/// Cross-branch join plan node (`RUN-010`, `RUN-020`; declared in `WP-M1-06`, planned in `M3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinNode {
    /// Left-hand side plan producing entity rows.
    pub lhs: PlanNode,
    /// Right-hand side plan resolved against batched LHS keys.
    pub rhs: PlanNode,
    /// Key-extraction pairs mapping LHS fields to RHS parameters.
    pub keys: Vec<JoinKeyPair>,
    /// Declared join cardinality (`RUN-021`).
    pub cardinality: JoinCardinality,
    /// Selected join execution strategy (`RUN-027`).
    pub strategy: JoinPlanStrategy,
}

/// Context-graph traversal plan node (`RUN-010`, `GQL-040`; declared in `WP-M1-06`, planned in `M2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraverseNode {
    /// Variable-independent arguments passed to `gap.traverse`.
    pub arguments: BTreeMap<String, ArgValue>,
    /// Projected subselection over `Subgraph`.
    pub selection: Vec<SelectionField>,
    /// Top-level response key.
    pub response_key: String,
    /// Conditional `@skip` / `@include` directives attached to `gap` or `traverse`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directives: Vec<SelectionDirective>,
}

/// Branch mutation plan node (`RUN-010`, `ADR-015`; declared in `WP-M1-06`, planned in `M6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutateNode {
    /// Target branch slug.
    pub branch: BranchId,
    /// Target branch UUIDv7.
    pub branch_uid: BranchUid,
    /// Mutation operation name.
    pub operation: String,
    /// Variable-independent mutation arguments.
    pub arguments: BTreeMap<String, ArgValue>,
    /// Projected subselection over the mutation payload.
    pub selection: Vec<SelectionField>,
    /// Top-level response key.
    pub response_key: String,
    /// Conditional `@skip` / `@include` directives attached to this root field (or inherited from
    /// an enclosing root fragment).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directives: Vec<SelectionDirective>,
    /// Whether `@dryRun` was requested (`RUN-073`).
    pub dry_run: bool,
}

/// Policy approval gate node (`RUN-010`, `RUN-071`; declared in `WP-M1-06`, planned in `M6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateNode {
    /// Optional pre-allocated approval identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalId>,
    /// Deterministic human-readable approval summary (`RUN-071`).
    pub summary: String,
    /// Gated plan subtree executed only after approval.
    pub child: PlanNode,
}

/// Planned `VALUE` binding extracted from an upstream pipeline step (`FLOW-003`, `FLOW-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueBindingPlan {
    /// Upstream producer step ID.
    pub from_step: String,
    /// Original validated JSON-Pointer string.
    pub path: String,
    /// Pre-parsed [`PointerSegment`] sequence.
    pub segments: Vec<PointerSegment>,
    /// Target variable name in the consuming step (without `$`).
    pub to_var: String,
    /// Declared GraphQL input type of `$toVar`, if known statically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_var_type: Option<String>,
    /// Policy applied when the extracted value is missing or `null`.
    pub on_missing: MissingBindingPolicy,
}

/// Planned `FOREACH_ITEM` batched binding extracted from an upstream pipeline step (`FLOW-005`,
/// `FLOW-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchBindingPlan {
    /// Upstream producer step ID.
    pub from_step: String,
    /// Original validated JSON-Pointer string.
    pub path: String,
    /// Pre-parsed [`PointerSegment`] sequence.
    pub segments: Vec<PointerSegment>,
    /// Target variable name in the consuming step (without `$`).
    pub to_var: String,
    /// Declared GraphQL input type of `$toVar`, if known statically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_var_type: Option<String>,
    /// Policy applied when the extracted list is missing or empty.
    pub on_missing: MissingBindingPolicy,
}

/// Scalar/object/list `VALUE` binding wrapper around a step execution node (`FLOW-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowBindNode {
    /// Identifier of the consuming pipeline step.
    pub step_id: String,
    /// Deterministically sorted `VALUE` bindings (`(to_var, from_step, path)`).
    pub bindings: Vec<ValueBindingPlan>,
    /// Wrapped step plan node.
    pub child: Box<PlanNode>,
}

/// Batched `FOREACH_ITEM` binding wrapper around a step execution node (`FLOW-005`, `FLOW-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchBindNode {
    /// Identifier of the consuming pipeline step.
    pub step_id: String,
    /// Target branch slug for batch dispatch.
    pub target_branch: BranchId,
    /// Target branch UID for batch dispatch.
    pub target_branch_uid: BranchUid,
    /// Maximum batch size advertised by `target_branch`.
    pub max_batch_size: u32,
    /// Whether `allow_per_key_fallback = true` was required (`<= 16` items cap).
    pub per_key_fallback_used: bool,
    /// Pre-computed worst-case multiplicative fanout (`FLOW-005`).
    pub effective_fanout: u64,
    /// Deterministically sorted `FOREACH_ITEM` bindings (`(to_var, from_step, path)`).
    pub bindings: Vec<BatchBindingPlan>,
    /// Wrapped step plan node.
    pub child: Box<PlanNode>,
}

/// Compiled plan for a single step inside a [`DataflowPipelineNode`] (`FLOW-005`, `FLOW-008`,
/// `FLOW-011`, `FLOW-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStepPlan {
    /// Unique step identifier.
    pub step_id: String,
    /// Zero-based topological wave index.
    pub wave_index: usize,
    /// Sorted deduplicated dependency step IDs (`dependsOn ∪ bindings[*].from_step`).
    pub depends_on: Vec<String>,
    /// Primary owning branch slug.
    pub branch: BranchId,
    /// Primary owning branch UUIDv7.
    pub branch_uid: BranchUid,
    /// Pinned branch trust tier (`T0`/`T1`/`T2`).
    pub trust_tier: TrustTier,
    /// Pinned branch status (`ACTIVE`/`DRIFT`/`QUARANTINED`/`DISABLED`).
    pub branch_status: BranchStatus,
    /// Primary target operation identifier (`<branch>.<name>`).
    pub operation_id: OperationId,
    /// Operation kind (`QUERY`/`MUTATION`).
    pub operation_kind: OpKind,
    /// Pinned side-effect metadata (`ADR-015`).
    pub side_effect: SideEffect,
    /// Whether the operation is marked idempotent (`NGC-030`).
    pub idempotent: bool,
    /// Optional `@compensate(with: ...)` operation identifier for sagas (`FLOW-011`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensate_operation: Option<String>,
    /// Static sensitivity classification (`"normal"`, `"pii"`, `"confidential"`).
    pub classification: String,
    /// Sorted transitive dataflow ancestor step IDs (for `FLOW-008` Rule-of-Two taint).
    pub dataflow_ancestors: Vec<String>,
    /// Hex-encoded `blake3-256` `spec_hash` of the owning branch (`FLOW-012`).
    pub spec_hash_hex: String,
    /// Hex-encoded `blake3-256` `pinned_desc_hash` of the owning branch (`FLOW-012`).
    pub pinned_desc_hash_hex: String,
    /// Hex-encoded `blake3-256` `desc_hash` of the operation (`FLOW-012`).
    pub operation_desc_hash_hex: String,
    /// Variable-independent template arguments from `PipelineStepInput.variables`.
    pub step_variables: BTreeMap<String, ArgValue>,
    /// Worst-case multiplicative fanout (`>= 1`).
    pub effective_fanout: u64,
    /// Unmultiplied `GQL-041` cost of one execution of this step.
    pub step_cost: u64,
    /// Total weighted cost (`effective_fanout * step_cost`).
    pub total_step_cost: u64,
    /// Compiled step execution node (`Fetch`, `Mutate`, `Parallel`, wrapped in `DataflowBind` / `BatchBind`).
    pub node: PlanNode,
}

/// Deterministic topological wave of independent pipeline steps (`FLOW-002`, `FLOW-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineWavePlan {
    /// Zero-based topological wave index.
    pub wave_index: usize,
    /// Steps in this wave, sorted deterministically by `(step_id, branch, operation_id)`.
    pub steps: Vec<PipelineStepPlan>,
}

/// Root IR node for a compiled `GapQuery.pipeline` or `GapMutation.runPipeline` DAG (`FLOW-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowPipelineNode {
    /// Top-level response key (`alias` or `"pipeline"` / `"runPipeline"`).
    pub response_key: String,
    /// Optional caller-supplied `contextId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// `true` for `GapMutation.runPipeline`, `false` for `GapQuery.pipeline`.
    pub is_mutation: bool,
    /// Whether `failFast` is enabled (`FLOW-009`).
    pub fail_fast: bool,
    /// Whether reverse `@compensate` saga rollback is enabled (`FLOW-011`).
    pub saga: bool,
    /// Optional pipeline-level idempotency key (`FLOW-011`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Outer `GQL-041` selection cost.
    pub outer_cost: u64,
    /// Maximum `effective_fanout` across all steps in the pipeline.
    pub max_effective_fanout: u64,
    /// Combined `GQL-041` pipeline cost (`outer_cost + sum_s effective_fanout(s) * step_cost(s)`).
    pub total_cost: u64,
    /// Ordered topological execution waves.
    pub waves: Vec<PipelineWavePlan>,
}

/// Compiled variable-independent pipeline plan paired with snapshot policy metadata (`FLOW-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelinePlan {
    /// Compiled dataflow DAG IR node.
    pub pipeline: DataflowPipelineNode,
    /// Selected GraphQL operation name, if any.
    pub operation_name: Option<String>,
    /// Static `GQL-041` cost summary and warnings.
    pub cost: PlanCost,
    /// Sorted, deduplicated branches touched across all steps.
    pub branches: Vec<BranchId>,
    /// Pinned Cedar policy version (`TM-22`).
    pub policy_version: u64,
}

impl PipelinePlan {
    /// Converts this [`PipelinePlan`] into a unified [`Plan`] (`FLOW-005`).
    #[must_use]
    pub fn into_plan(self) -> Plan {
        Plan {
            root: PlanNode::DataflowPipeline(Box::new(self.pipeline)),
            operation_name: self.operation_name,
            cost: self.cost,
            branches: self.branches,
            policy_version: self.policy_version,
        }
    }
}

/// Execution plan tree node (`RUN-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanNode {
    /// Single root-field or entity fetch against one branch (`RUN-010`, `RUN-011`).
    Fetch(Fetch),
    /// Independent child nodes executed concurrently in deterministic `(branch_id, operation, response_key)` order (`RUN-013`, `RUN-015`).
    Parallel {
        /// Child plan nodes.
        nodes: Vec<PlanNode>,
    },
    /// Ordered stages executed sequentially (`RUN-010`).
    Sequence {
        /// Child plan nodes in execution order.
        nodes: Vec<PlanNode>,
    },
    /// Stitches nested entity/join payloads into `path` (`RUN-010`).
    Flatten {
        /// Response path segments.
        path: Vec<String>,
        /// Child plan node producing values for `path`.
        child: Box<PlanNode>,
    },
    /// Cross-branch batched join (`RUN-020`; declared only in `WP-M1-06`).
    Join(Box<JoinNode>),
    /// Bounded context-graph traversal (`GQL-040`; declared only in `WP-M1-06`).
    Traverse(Box<TraverseNode>),
    /// Side-effecting branch mutation (`ADR-015`; declared only in `WP-M1-06`).
    Mutate(Box<MutateNode>),
    /// Policy approval gate (`RUN-071`; declared only in `WP-M1-06`).
    Gate(Box<GateNode>),
    /// Bounded static acyclic dataflow pipeline (`FLOW-005`).
    DataflowPipeline(Box<DataflowPipelineNode>),
    /// Scalar/object/list `VALUE` step binding wrapper (`FLOW-005`).
    DataflowBind(Box<DataflowBindNode>),
    /// Batched `FOREACH_ITEM` step binding wrapper (`FLOW-005`, `FLOW-006`).
    BatchBind(Box<BatchBindNode>),
}

/// Compiled, immutable, variable-independent GAP-QL execution plan (`RUN-010`, `RUN-013`, `RUN-014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Root execution node (`Fetch` for a single root field, `Parallel` for multiple independent fetches).
    pub root: PlanNode,
    /// Selected GraphQL operation name, or `None` for an anonymous query.
    pub operation_name: Option<String>,
    /// Static `GQL-041` query cost computed prior to execution (`RUN-005`).
    pub cost: PlanCost,
    /// Deduplicated, deterministically sorted [`BranchId`]s touched by this plan (`RUN-013`).
    pub branches: Vec<BranchId>,
    /// Cedar policy version under which this plan was compiled (`RUN-014`).
    pub policy_version: u64,
}

/// Converts `plan` into a canonical `serde_json::Value` whose object maps are backed by `BTreeMap`
/// (`Brief §3.5`).
#[must_use]
pub fn plan_to_value(plan: &Plan) -> serde_json::Value {
    serde_json::to_value(plan).unwrap_or(serde_json::Value::Null)
}

/// Renders `plan` into compact JSON text with every object's keys sorted lexicographically via
/// `serde_json::Map` (`BTreeMap`, `Brief §3.5`).
#[must_use]
pub fn plan_compact_json(plan: &Plan) -> String {
    let val = plan_to_value(plan);
    serde_json::to_string(&val).unwrap_or_default()
}

/// Computes the 64-character lowercase hexadecimal `blake3` digest of the compact sorted JSON
/// representation of `plan` (`RUN-010`, `RUN-013`, `Brief §3.5`).
#[must_use]
pub fn plan_hash(plan: &Plan) -> String {
    let compact = plan_compact_json(plan);
    blake3::hash(compact.as_bytes()).to_hex().to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    // spec: RUN-010, RUN-013
    #[test]
    fn plan_compact_json_and_hash_sort_keys_deterministically() {
        let branch: BranchId = "shop".parse().expect("shop");
        let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
        let p = Plan {
            root: PlanNode::Fetch(Fetch {
                branch: branch.clone(),
                branch_uid: uid,
                operation: "ping".to_owned(),
                arguments: BTreeMap::new(),
                selection: Vec::new(),
                response_key: "ping".to_owned(),
                directives: Vec::new(),
                pushdown: Pushdown::default(),
            }),
            operation_name: None,
            cost: PlanCost {
                planned_cost: 1,
                effective_budget: None,
                warnings: Vec::new(),
            },
            branches: vec![branch],
            policy_version: 0,
        };
        let compact = plan_compact_json(&p);
        assert!(compact.starts_with(r#"{"branches":["shop"],"cost":{"planned_cost":1}"#));
        assert_eq!(
            plan_hash(&p),
            blake3::hash(compact.as_bytes()).to_hex().to_string()
        );
    }

    // spec: FLOW-005, RUN-010
    #[test]
    fn dataflow_pipeline_ir_nodes_roundtrip_serde_and_hash() {
        let shop: BranchId = "shop".parse().expect("shop");
        let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
        let op_id: OperationId = "shop.customer".parse().expect("op");
        let fetch = PlanNode::Fetch(Fetch {
            branch: shop.clone(),
            branch_uid: uid,
            operation: "customer".to_owned(),
            arguments: BTreeMap::from([("id".to_owned(), ArgValue::Variable("cid".to_owned()))]),
            selection: vec![SelectionField::leaf("id")],
            response_key: "customer".to_owned(),
            directives: Vec::new(),
            pushdown: Pushdown::default(),
        });
        let bound = PlanNode::DataflowBind(Box::new(DataflowBindNode {
            step_id: "s2".to_owned(),
            bindings: vec![ValueBindingPlan {
                from_step: "s1".to_owned(),
                path: "/customers/0/id".to_owned(),
                segments: vec![
                    PointerSegment::Key("customers".to_owned()),
                    PointerSegment::Key("0".to_owned()),
                    PointerSegment::Key("id".to_owned()),
                ],
                to_var: "cid".to_owned(),
                to_var_type: Some("Int!".to_owned()),
                on_missing: MissingBindingPolicy::Skip,
            }],
            child: Box::new(fetch),
        }));
        let batched = PlanNode::BatchBind(Box::new(BatchBindNode {
            step_id: "s2".to_owned(),
            target_branch: shop.clone(),
            target_branch_uid: uid,
            max_batch_size: 100,
            per_key_fallback_used: false,
            effective_fanout: 10,
            bindings: vec![BatchBindingPlan {
                from_step: "s1".to_owned(),
                path: "/customers/[*]/id".to_owned(),
                segments: vec![
                    PointerSegment::Key("customers".to_owned()),
                    PointerSegment::Wildcard,
                    PointerSegment::Key("id".to_owned()),
                ],
                to_var: "cid".to_owned(),
                to_var_type: Some("Int!".to_owned()),
                on_missing: MissingBindingPolicy::Skip,
            }],
            child: Box::new(bound),
        }));
        let step = PipelineStepPlan {
            step_id: "s2".to_owned(),
            wave_index: 1,
            depends_on: vec!["s1".to_owned()],
            branch: shop.clone(),
            branch_uid: uid,
            trust_tier: TrustTier::T0,
            branch_status: BranchStatus::Active,
            operation_id: op_id,
            operation_kind: OpKind::Query,
            side_effect: SideEffect {
                level: gap_core::snapshot::SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            compensate_operation: None,
            classification: "normal".to_owned(),
            dataflow_ancestors: vec!["s1".to_owned()],
            spec_hash_hex: "11".repeat(32),
            pinned_desc_hash_hex: "22".repeat(32),
            operation_desc_hash_hex: "33".repeat(32),
            step_variables: BTreeMap::new(),
            effective_fanout: 10,
            step_cost: 2,
            total_step_cost: 20,
            node: batched,
        };
        let pipe = Plan {
            root: PlanNode::DataflowPipeline(Box::new(DataflowPipelineNode {
                response_key: "pipeline".to_owned(),
                context_id: Some("ctx".to_owned()),
                is_mutation: false,
                fail_fast: false,
                saga: false,
                idempotency_key: None,
                outer_cost: 10,
                max_effective_fanout: 10,
                total_cost: 30,
                waves: vec![PipelineWavePlan {
                    wave_index: 1,
                    steps: vec![step],
                }],
            })),
            operation_name: None,
            cost: PlanCost {
                planned_cost: 30,
                effective_budget: None,
                warnings: Vec::new(),
            },
            branches: vec![shop],
            policy_version: 1,
        };
        let encoded = serde_json::to_string(&pipe).expect("serialize");
        let decoded: Plan = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, pipe);
        assert_eq!(plan_hash(&decoded), plan_hash(&pipe));
    }
}
