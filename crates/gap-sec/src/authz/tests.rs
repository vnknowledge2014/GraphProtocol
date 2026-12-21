#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use gap_core::context::{ActorRef, AttrValue, Principal, PrincipalKind};
use gap_core::error::ErrorCode;
use gap_core::ids::TenantId;
use gap_core::snapshot::{BranchStatus, OpKind, SideEffectLevel, TrustTier};

use super::engine::{
    AuthzContext, CompiledPolicySet, DecisionKind, PolicyStore, ResourceAttributes,
};
use super::layer::{
    FieldClassification, FieldDecisionOutcome, GENERIC_FORBIDDEN_MESSAGE, InMemoryDecisionLog,
    QueryDenyPolicy, TouchedFieldRef, TouchedPlanSurface, authorize_plan_surface,
    should_log_decision, visibility_bitset,
};
use super::schema::{AuthzAction, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA, ResourceKind};

const AUTO_APPROVE_POLICY: &str = include_str!("../../../../policies/auto-approve.cedar");

fn tenant(name: &str) -> TenantId {
    TenantId::new(name).expect("valid tenant id")
}

fn principal_with_groups(
    id: &str,
    kind: PrincipalKind,
    tenant: TenantId,
    groups: &[&str],
) -> Principal {
    let mut p = Principal::new(id, kind, tenant);
    p.attrs.insert(
        "groups".to_owned(),
        AttrValue::List(groups.iter().map(|g| (*g).to_owned()).collect()),
    );
    p
}

// spec: SEC-020, SEC-021, SEC-022, INV-04
#[test]
fn inv_04_authz_default_deny_and_forbid_overrides_permit() {
    let compiled = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, AUTO_APPROVE_POLICY],
    )
    .expect("built-in policies should compile");

    let acme = tenant("acme");
    let ctx = AuthzContext::minimal(acme.clone());

    // Unaffiliated principal (no matching permit) => default deny.
    let anon = Principal::new("anon-1", PrincipalKind::Agent, acme.clone());
    let order_read = ResourceAttributes::operation(
        "orders.get",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    let deny_anon = compiled.evaluate_single(&anon, AuthzAction::Execute, &order_read, &ctx);
    assert_eq!(deny_anon.decision, DecisionKind::Deny);
    assert!(deny_anon.determining_policies.is_empty());

    // Read-only agent allowed on NONE / non-T2 / ACTIVE same-tenant resource.
    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let allow_read = compiled.evaluate_single(&reader, AuthzAction::Execute, &order_read, &ctx);
    assert_eq!(allow_read.decision, DecisionKind::Allow);
    assert!(
        allow_read
            .determining_policies
            .iter()
            .any(|id| id == "permit-agents-readonly")
    );

    // Operator cannot mutate T2 untrusted operation even though operators permits non-T2.
    let operator =
        principal_with_groups("op-1", PrincipalKind::Human, acme.clone(), &["operators"]);
    let t2_mutate = ResourceAttributes::operation(
        "untrusted.mutate",
        acme.clone(),
        "ext",
        TrustTier::T2,
        SideEffectLevel::Reversible,
    );
    let deny_t2 = compiled.evaluate_single(&operator, AuthzAction::Mutate, &t2_mutate, &ctx);
    assert_eq!(deny_t2.decision, DecisionKind::Deny);
    assert!(
        deny_t2
            .determining_policies
            .iter()
            .any(|id| id == "forbid-mutate-untrusted-t2")
    );

    // Irreversible mutation is denied without four-eyes approval even for admin, then allowed once approved by another user.
    let admin = principal_with_groups("admin-1", PrincipalKind::Human, acme.clone(), &["admins"]);
    let irrev = ResourceAttributes::operation(
        "orders.refund",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::Irreversible,
    );
    let deny_unapproved = compiled.evaluate_single(&admin, AuthzAction::Mutate, &irrev, &ctx);
    assert_eq!(deny_unapproved.decision, DecisionKind::Deny);
    assert!(
        deny_unapproved
            .determining_policies
            .iter()
            .any(|id| id == "forbid-mutate-irreversible-or-unknown-unapproved")
    );

    let mut approved_ctx = ctx.clone();
    approved_ctx.approved = true;
    approved_ctx.approver_is_different = true;
    let allow_approved =
        compiled.evaluate_single(&admin, AuthzAction::Mutate, &irrev, &approved_ctx);
    assert_eq!(allow_approved.decision, DecisionKind::Allow);

    // Cross-tenant access forbidden unless admin:impersonate is held.
    let beta = tenant("beta");
    let beta_res = ResourceAttributes::operation(
        "beta.read",
        beta,
        "billing",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    let cross_denied = compiled.evaluate_single(&admin, AuthzAction::Execute, &beta_res, &ctx);
    assert_eq!(cross_denied.decision, DecisionKind::Deny);
    assert!(
        cross_denied
            .determining_policies
            .iter()
            .any(|id| id == "forbid-cross-tenant-without-impersonate")
    );

    let mut super_admin = admin.clone();
    super_admin.scopes.insert("admin:impersonate".to_owned());
    let cross_allowed =
        compiled.evaluate_single(&super_admin, AuthzAction::Execute, &beta_res, &ctx);
    assert_eq!(cross_allowed.decision, DecisionKind::Allow);

    // Rule-of-Two high risk (>= 100) forbids unapproved reversible mutation.
    let rev = ResourceAttributes::operation(
        "orders.updateNote",
        acme,
        "commerce",
        TrustTier::T0,
        SideEffectLevel::Reversible,
    );
    let mut high_risk_ctx = ctx;
    high_risk_ctx.risk_score = 100;
    let deny_high_risk =
        compiled.evaluate_single(&operator, AuthzAction::Mutate, &rev, &high_risk_ctx);
    assert_eq!(deny_high_risk.decision, DecisionKind::Deny);
    assert!(
        deny_high_risk
            .determining_policies
            .iter()
            .any(|id| id == "forbid-mutate-rule-of-two-high-risk")
    );
}

// spec: SEC-020
// TM-22
#[test]
fn policy_store_atomic_reload_failure_retains_previous_and_version_invalidates_plan() {
    let store = PolicyStore::default_builtin().expect("default policy store");
    let initial = store.pin();
    assert_eq!(initial.policy_version_hex().len(), 64);

    // Invalid policy text fails reload and keeps the previously pinned CompiledPolicySet active.
    let err = store
        .reload(DEFAULT_CEDAR_SCHEMA, &["permit ( invalid syntax );"])
        .expect_err("invalid policy syntax must fail reload");
    assert_eq!(err.code(), ErrorCode::ValidationError);
    let still_active = store.pin();
    assert_eq!(
        still_active.policy_version_hex(),
        initial.policy_version_hex()
    );
    assert_eq!(
        still_active.policy_version_u64(),
        initial.policy_version_u64()
    );

    // Valid policy reload atomically swaps and bumps policy_version, flagging stale cached plans.
    let updated = store
        .reload(
            DEFAULT_CEDAR_SCHEMA,
            &[DEFAULT_CEDAR_POLICIES, AUTO_APPROVE_POLICY],
        )
        .expect("adding auto-approve policy succeeds");
    assert_ne!(updated.policy_version_u64(), initial.policy_version_u64());
    assert_ne!(updated.policy_version_hex(), initial.policy_version_hex());

    let acme = tenant("acme");
    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let surface = TouchedPlanSurface {
        request_id: "req-stale-policy".to_owned(),
        operation_kind: OpKind::Query,
        plan_policy_version: initial.policy_version_u64(),
        fields: vec![TouchedFieldRef {
            path: "order.id".to_owned(),
            type_name: "Order".to_owned(),
            field_name: "id".to_owned(),
            nullable: false,
            joined_rhs: false,
            classification: FieldClassification::Normal,
            resource: ResourceAttributes::operation(
                "Order.id",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
        }],
    };
    let report = authorize_plan_surface(
        &updated,
        &reader,
        &[],
        &surface,
        &AuthzContext::minimal(acme),
        QueryDenyPolicy::NullWithError,
        None,
    );
    assert!(!report.policy_version_matches);
    assert_eq!(report.policy_version_u64, updated.policy_version_u64());
}

// spec: SEC-012
#[test]
fn authz_delegation_intersection_blocks_privilege_elevation() {
    let compiled = CompiledPolicySet::default_builtin().expect("default policies");
    let acme = tenant("acme");
    let ctx = AuthzContext::minimal(acme.clone());

    // Operator agent delegated by a read-only human cannot mutate because intersection fails.
    let mut operator_agent = principal_with_groups(
        "agent-op",
        PrincipalKind::Agent,
        acme.clone(),
        &["operators"],
    );
    operator_agent.delegation.push(ActorRef {
        id: "human-readonly".to_owned(),
        kind: PrincipalKind::Human,
    });
    operator_agent.attrs.insert(
        "delegator:human-readonly:groups".to_owned(),
        AttrValue::List(vec!["agents-readonly".to_owned()]),
    );

    let rev_op = ResourceAttributes::operation(
        "orders.cancel",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::Reversible,
    );
    let denied = compiled.evaluate_principal(&operator_agent, AuthzAction::Mutate, &rev_op, &ctx);
    assert_eq!(denied.decision, DecisionKind::Deny);
    assert_eq!(
        denied.evaluated_actors,
        vec!["agent-op".to_owned(), "human-readonly".to_owned()]
    );

    // Explicit delegators list: operator human + operators agent => allowed on Execute & Mutate.
    let operator_human =
        principal_with_groups("human-op", PrincipalKind::Human, acme, &["operators"]);
    let allowed = compiled.evaluate_with_delegators(
        &operator_agent,
        &[operator_human],
        AuthzAction::Mutate,
        &rev_op,
        &ctx,
    );
    assert_eq!(allowed.decision, DecisionKind::Allow);
    assert_eq!(
        allowed.evaluated_actors,
        vec!["agent-op".to_owned(), "human-op".to_owned()]
    );
}

// spec: SEC-021, SEC-023
// TM-21
#[test]
fn authz_layer_joined_rhs_denial_nulls_without_leaking_policy_ids_and_redacts_pii() {
    let compiled = CompiledPolicySet::default_builtin().expect("default policies");
    let acme = tenant("acme");
    let mut reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    reader.scopes = BTreeSet::from(["read:orders".to_owned()]);

    // LHS order total is T0 ACTIVE; joined RHS customer email is T0 PII; joined RHS secret note is quarantined/denied.
    let lhs_resource = ResourceAttributes::operation(
        "Order.totalCents",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    let rhs_pii = ResourceAttributes::operation(
        "Customer.email",
        acme.clone(),
        "crm",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    let mut rhs_quarantined = ResourceAttributes::operation(
        "AuditNote.secret",
        acme.clone(),
        "internal-audit",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    rhs_quarantined.status = BranchStatus::Quarantined;

    let surface = TouchedPlanSurface {
        request_id: "req-join-tm21".to_owned(),
        operation_kind: OpKind::Query,
        plan_policy_version: compiled.policy_version_u64(),
        fields: vec![
            TouchedFieldRef {
                path: "orders.totalCents".to_owned(),
                type_name: "Order".to_owned(),
                field_name: "totalCents".to_owned(),
                nullable: false,
                joined_rhs: false,
                classification: FieldClassification::Normal,
                resource: lhs_resource,
            },
            TouchedFieldRef {
                path: "orders.customer.email".to_owned(),
                type_name: "Customer".to_owned(),
                field_name: "email".to_owned(),
                nullable: true,
                joined_rhs: true,
                classification: FieldClassification::Pii,
                resource: rhs_pii,
            },
            TouchedFieldRef {
                path: "orders.auditNote.secret".to_owned(),
                type_name: "AuditNote".to_owned(),
                field_name: "secret".to_owned(),
                nullable: true,
                joined_rhs: true,
                classification: FieldClassification::Normal,
                resource: rhs_quarantined.clone(),
            },
        ],
    };

    let log = InMemoryDecisionLog::new();
    let ctx = AuthzContext::minimal(acme.clone());
    let report = authorize_plan_surface(
        &compiled,
        &reader,
        &[],
        &surface,
        &ctx,
        QueryDenyPolicy::NullWithError,
        Some(&log),
    );
    assert!(report.allowed_execution);
    assert!(report.policy_version_matches);
    assert_eq!(
        report.field_decisions[0].outcome,
        FieldDecisionOutcome::Allowed
    );
    assert_eq!(
        report.field_decisions[1].outcome,
        FieldDecisionOutcome::RedactedPii
    );
    assert_eq!(
        report.field_decisions[2].outcome,
        FieldDecisionOutcome::NullWithError
    );

    let err = report.field_decisions[2]
        .client_error
        .as_ref()
        .expect("nullable RHS deny includes generic error");
    assert_eq!(err.code(), ErrorCode::Forbidden);
    assert_eq!(err.message(), GENERIC_FORBIDDEN_MESSAGE);
    assert!(!err.message().contains("permit-"));
    assert!(!err.message().contains("forbid-"));

    // Denied query field is always recorded in DecisionLog (100% deny capture).
    let log_entries = log.entries();
    assert!(
        log_entries
            .iter()
            .any(|e| e.resource_id == "AuditNote.secret" && e.decision == DecisionKind::Deny)
    );

    // With FailDocument on non-nullable or FailDocument policy, whole execution is blocked.
    let fail_doc_report = authorize_plan_surface(
        &compiled,
        &reader,
        &[],
        &surface,
        &ctx,
        QueryDenyPolicy::FailDocument,
        None,
    );
    assert!(!fail_doc_report.allowed_execution);
    assert_eq!(
        fail_doc_report.field_decisions[2].outcome,
        FieldDecisionOutcome::FailWhole
    );
    assert_eq!(
        fail_doc_report
            .document_error
            .as_ref()
            .map(gap_core::error::GapError::code),
        Some(ErrorCode::Forbidden)
    );

    // Granting pii:read unmasks Customer.email.
    reader.scopes.insert("pii:read".to_owned());
    let unmasked = authorize_plan_surface(
        &compiled,
        &reader,
        &[],
        &surface,
        &ctx,
        QueryDenyPolicy::NullWithError,
        None,
    );
    assert_eq!(
        unmasked.field_decisions[1].outcome,
        FieldDecisionOutcome::Allowed
    );

    // Mutation touching a denied operation always rejects the whole plan.
    let mut_surface = TouchedPlanSurface {
        request_id: "req-mut-deny".to_owned(),
        operation_kind: OpKind::Mutation,
        plan_policy_version: compiled.policy_version_u64(),
        fields: vec![TouchedFieldRef {
            path: "quarantineMutation".to_owned(),
            type_name: "Mutation".to_owned(),
            field_name: "quarantineMutation".to_owned(),
            nullable: true,
            joined_rhs: false,
            classification: FieldClassification::Normal,
            resource: rhs_quarantined,
        }],
    };
    let mut_report = authorize_plan_surface(
        &compiled,
        &reader,
        &[],
        &mut_surface,
        &ctx,
        QueryDenyPolicy::NullWithError,
        None,
    );
    assert!(!mut_report.allowed_execution);
    assert_eq!(
        mut_report.field_decisions[0].outcome,
        FieldDecisionOutcome::FailWhole
    );
}

// spec: RTE-010, INV-05
#[test]
fn inv_05_authz_visibility_bitset_hides_forbidden_elements() {
    let compiled = CompiledPolicySet::default_builtin().expect("default policies");
    let acme = tenant("acme");
    let beta = tenant("beta");
    let reader = principal_with_groups(
        "agent-discover",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );

    let mut el_ok = ResourceAttributes::operation(
        "el.orders.list",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    el_ok.kind = ResourceKind::Element;

    let mut el_t2 = ResourceAttributes::operation(
        "el.untrusted.search",
        acme.clone(),
        "ext",
        TrustTier::T2,
        SideEffectLevel::None,
    );
    el_t2.kind = ResourceKind::Element;

    let mut el_beta = ResourceAttributes::operation(
        "el.beta.list",
        beta,
        "commerce",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    el_beta.kind = ResourceKind::Element;

    let mut el_mut = ResourceAttributes::operation(
        "el.orders.refund",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::Irreversible,
    );
    el_mut.kind = ResourceKind::Element;

    let bits = visibility_bitset(
        &compiled,
        &reader,
        &[],
        &AuthzContext::minimal(acme),
        &[el_ok, el_t2, el_beta, el_mut],
    );
    assert_eq!(bits, vec![true, false, false, false]);
}

// spec: SEC-024
#[test]
fn authz_decision_log_captures_all_denies_all_mutations_and_samples_reads() {
    for req_idx in 0..20 {
        let req_id = format!("req-{req_idx}");
        assert!(should_log_decision(
            DecisionKind::Deny,
            AuthzAction::Execute,
            &req_id,
            "Order.id"
        ));
        assert!(should_log_decision(
            DecisionKind::Allow,
            AuthzAction::Mutate,
            &req_id,
            "orders.create"
        ));
        assert!(should_log_decision(
            DecisionKind::Allow,
            AuthzAction::AdminPolicy,
            &req_id,
            "policy.default"
        ));
        assert!(should_log_decision(
            DecisionKind::Allow,
            AuthzAction::DecideApproval,
            &req_id,
            "approval.1"
        ));
    }

    let mut sampled = 0usize;
    let total = 2_000usize;
    for i in 0..total {
        let req_id = format!("read-sample-{i}");
        if should_log_decision(
            DecisionKind::Allow,
            AuthzAction::Execute,
            &req_id,
            "Order.id",
        ) {
            sampled += 1;
        }
    }
    // 1% deterministic sampling over 2000 distinct requests yields ~20 hits (strictly bounded away from 0% and 100%).
    assert!(
        sampled > 5 && sampled < 60,
        "unexpected sample count: {sampled}"
    );
}

// spec: SEC-021, SEC-022, VEC-008, INV-04
#[test]
fn embedding_space_schema_entity_and_actions_authorize_correctly() {
    let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[DEFAULT_CEDAR_POLICIES])
        .expect("built-in schema and policies should compile");
    assert!(compiled.schema().has_entity("EmbeddingSpace"));

    let acme = tenant("acme");
    let beta = tenant("beta");
    let ctx = AuthzContext::minimal(acme.clone());

    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let operator =
        principal_with_groups("op-1", PrincipalKind::Human, acme.clone(), &["operators"]);

    let space_active = ResourceAttributes::embedding_space(
        "docs_public",
        acme.clone(),
        "vec_main",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Discover, &space_active, &ctx)
            .decision,
        DecisionKind::Allow
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Execute, &space_active, &ctx)
            .decision,
        DecisionKind::Allow
    );

    let mut space_inactive = space_active.clone();
    space_inactive.status = BranchStatus::Disabled;
    for action in [
        AuthzAction::Discover,
        AuthzAction::Execute,
        AuthzAction::Mutate,
    ] {
        let res = compiled.evaluate_single(&operator, action, &space_inactive, &ctx);
        assert_eq!(res.decision, DecisionKind::Deny);
        assert!(
            res.determining_policies
                .iter()
                .any(|id| id == "forbid-embedding-space-inactive")
        );
    }

    let space_t2 = ResourceAttributes::embedding_space(
        "untrusted_corpus",
        acme.clone(),
        "vec_ext",
        TrustTier::T2,
        SideEffectLevel::Reversible,
    );
    assert_eq!(
        compiled
            .evaluate_single(&operator, AuthzAction::Mutate, &space_t2, &ctx)
            .decision,
        DecisionKind::Deny
    );

    let space_beta = ResourceAttributes::embedding_space(
        "beta_private",
        beta,
        "vec_beta",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Execute, &space_beta, &ctx)
            .decision,
        DecisionKind::Deny
    );

    let custom_policy = r#"
@id("permit-space-scoped-docs")
permit (
    principal,
    action == Action::"Execute",
    resource is EmbeddingSpace
) when {
    resource in Branch::"vec_main"
        && resource.space == "docs_public"
        && principal.tenant == resource.tenant
};
"#;
    let custom = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[custom_policy])
        .expect("EmbeddingSpace policy using resource is/in/space must compile");
    let anon = Principal::new("anon", PrincipalKind::Agent, acme.clone());
    assert_eq!(
        custom
            .evaluate_single(&anon, AuthzAction::Execute, &space_active, &ctx)
            .decision,
        DecisionKind::Allow
    );
    let other_space = ResourceAttributes::embedding_space(
        "other_space",
        acme,
        "vec_main",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    assert_eq!(
        custom
            .evaluate_single(&anon, AuthzAction::Execute, &other_space, &ctx)
            .decision,
        DecisionKind::Deny
    );
}

// spec: SEC-022, FLOW-008, INV-04
#[test]
fn tainted_dataflow_context_forbids_unapproved_mutation_and_allows_four_eyes_approval() {
    let compiled = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, AUTO_APPROVE_POLICY],
    )
    .expect("built-in policies with taintedDataflow must compile");

    let acme = tenant("acme");
    let operator =
        principal_with_groups("op-1", PrincipalKind::Human, acme.clone(), &["operators"]);
    let reversible_upsert = ResourceAttributes::operation(
        "vec.upsertPoints",
        acme.clone(),
        "vec_main",
        TrustTier::T1,
        SideEffectLevel::Reversible,
    );

    let mut clean_ctx = AuthzContext::minimal(acme.clone());
    clean_ctx.risk_score = 20;
    assert_eq!(
        compiled
            .evaluate_single(
                &operator,
                AuthzAction::Mutate,
                &reversible_upsert,
                &clean_ctx
            )
            .decision,
        DecisionKind::Allow
    );

    let mut tainted_unapproved = clean_ctx.clone();
    tainted_unapproved.tainted_dataflow = true;
    let deny_unapproved = compiled.evaluate_single(
        &operator,
        AuthzAction::Mutate,
        &reversible_upsert,
        &tainted_unapproved,
    );
    assert_eq!(deny_unapproved.decision, DecisionKind::Deny);
    assert!(
        deny_unapproved
            .determining_policies
            .iter()
            .any(|id| id == "forbid-mutate-tainted-dataflow")
    );

    let mut self_approved = tainted_unapproved.clone();
    self_approved.approved = true;
    self_approved.approver_is_different = false;
    assert_eq!(
        compiled
            .evaluate_single(
                &operator,
                AuthzAction::Mutate,
                &reversible_upsert,
                &self_approved
            )
            .decision,
        DecisionKind::Deny
    );

    let mut four_eyes_approved = tainted_unapproved;
    four_eyes_approved.approved = true;
    four_eyes_approved.approver_is_different = true;
    assert_eq!(
        compiled
            .evaluate_single(
                &operator,
                AuthzAction::Mutate,
                &reversible_upsert,
                &four_eyes_approved
            )
            .decision,
        DecisionKind::Allow
    );
}

// spec: SEC-020, SEC-022, INV-04
#[test]
fn sec_020_inv_04_cedar_static_type_validation_rejects_mismatched_and_invalid_expressions() {
    let invalid_policies = [
        (
            "resource != str",
            r#"permit (principal, action == Action::"Execute", resource) when { resource != "str" };"#,
        ),
        (
            "!(resource == str)",
            r#"permit (principal, action == Action::"Execute", resource) when { !(resource == "str") };"#,
        ),
        (
            "!(resource in str)",
            r#"permit (principal, action == Action::"Execute", resource) when { !(resource in "str") };"#,
        ),
        (
            "resource in str",
            r#"permit (principal, action == Action::"Execute", resource) when { resource in "vec_main" };"#,
        ),
        (
            "principal in Branch",
            r#"permit (principal, action == Action::"Execute", resource) when { principal in Branch::"vec_main" };"#,
        ),
        (
            "resource in Group",
            r#"permit (principal, action == Action::"Execute", resource) when { resource in Group::"admins" };"#,
        ),
        (
            "principal.scopes in str",
            r#"permit (principal, action == Action::"Execute", resource) when { principal.scopes in "read:all" };"#,
        ),
        (
            "resource.space in SetString",
            r#"permit (principal, action == Action::"Execute", resource) when { resource.space in ["a", "b"] };"#,
        ),
        (
            "123 == resource.status",
            r#"permit (principal, action == Action::"Execute", resource) when { 123 == resource.status };"#,
        ),
        (
            "123 != resource.status",
            r#"permit (principal, action == Action::"Execute", resource) when { 123 != resource.status };"#,
        ),
        (
            "str <= context.riskScore",
            r#"permit (principal, action == Action::"Execute", resource) when { "100" <= context.riskScore };"#,
        ),
        (
            "resource.status < str",
            r#"permit (principal, action == Action::"Execute", resource) when { resource.status < "z" };"#,
        ),
        (
            "resource < 5",
            r#"permit (principal, action == Action::"Execute", resource) when { resource < 5 };"#,
        ),
        (
            "principal == 5",
            r#"permit (principal, action == Action::"Execute", resource) when { principal == 5 };"#,
        ),
        (
            "principal == Group",
            r#"permit (principal, action == Action::"Execute", resource) when { principal == Group::"admins" };"#,
        ),
        (
            "principal.tenant == context.riskScore",
            r#"permit (principal, action == Action::"Execute", resource) when { principal.tenant == context.riskScore };"#,
        ),
        (
            "bare resource in when",
            r#"permit (principal, action == Action::"Execute", resource) when { resource };"#,
        ),
        (
            "bare string in when",
            r#"permit (principal, action == Action::"Execute", resource) when { "ok" };"#,
        ),
        (
            "negated non-bool attr",
            r#"permit (principal, action == Action::"Execute", resource) when { !(resource.status) };"#,
        ),
        (
            "non-bool in &&",
            r#"permit (principal, action == Action::"Execute", resource) when { resource.status && true };"#,
        ),
        (
            "contains with int item",
            r#"permit (principal, action == Action::"Execute", resource) when { principal.scopes.contains(123) };"#,
        ),
        (
            "startsWith with int prefix",
            r#"permit (principal, action == Action::"Execute", resource) when { resource.status.startsWith(123) };"#,
        ),
        (
            "principal != str",
            r#"permit (principal, action == Action::"Execute", resource) when { principal != "str" };"#,
        ),
        (
            "principal in [Branch]",
            r#"permit (principal, action == Action::"Execute", resource) when { principal in [Branch::"vec_main"] };"#,
        ),
        (
            "resource in [Group]",
            r#"permit (principal, action == Action::"Execute", resource) when { resource in [Group::"admins"] };"#,
        ),
        (
            "negated attr type mismatch",
            r#"permit (principal, action == Action::"Execute", resource) when { !(resource.status == 123) };"#,
        ),
        (
            "heterogeneous set",
            r#"permit (principal, action == Action::"Execute", resource) when { resource in [Branch::"vec_main", "str"] };"#,
        ),
    ];

    for (label, policy) in invalid_policies {
        let err = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy])
            .expect_err(&format!("{label} must fail static Cedar validation"));
        assert_eq!(
            err.code(),
            ErrorCode::ValidationError,
            "expected ValidationError for `{label}`, got {err:?}"
        );
    }

    // Valid symmetric comparisons, entity equality, and entity-in-set must compile cleanly.
    let valid_policy = r#"
permit (
    principal,
    action == Action::"Execute",
    resource
) when {
    principal == Principal::"alice"
        && resource in [Branch::"vec_main", Branch::"vec_alt"]
        && principal in [Group::"agents-readonly"]
        && 80 > context.riskScore
        && "ACTIVE" == resource.status
        && resource.id.startsWith("vec.")
        && (!(resource has space) || resource.space != "secret_docs")
};
"#;
    CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[valid_policy])
        .expect("valid symmetric Cedar expressions must compile");
}

// spec: SEC-020, SEC-022, VEC-008, INV-04
#[test]
fn inv_04_forbid_with_optional_space_none_and_or_clause_never_fails_open() {
    let acme = tenant("acme");
    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let op_no_space = ResourceAttributes::operation(
        "orders.get",
        acme.clone(),
        "commerce",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    assert!(op_no_space.space.is_none());

    // 1) `forbid (...) when { resource.space == "restricted" || context.taintedDataflow }`
    // MUST NOT fail open when `resource.space` is None and `taintedDataflow` is true (or false).
    let policy_or = r#"
@id("permit-all-exec")
permit (principal, action == Action::"Execute", resource) when { principal.tenant == resource.tenant };

@id("forbid-restricted-or-tainted")
forbid (principal, action == Action::"Execute", resource) when {
    resource.space == "restricted" || context.taintedDataflow
};
"#;
    let compiled_or = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_or])
        .expect("or-forbid policy compiles");
    let mut tainted_ctx = AuthzContext::minimal(acme.clone());
    tainted_ctx.tainted_dataflow = true;
    let deny_tainted =
        compiled_or.evaluate_single(&reader, AuthzAction::Execute, &op_no_space, &tainted_ctx);
    assert_eq!(deny_tainted.decision, DecisionKind::Deny);
    assert!(
        deny_tainted
            .determining_policies
            .iter()
            .any(|id| id == "forbid-restricted-or-tainted")
    );

    let clean_ctx = AuthzContext::minimal(acme.clone());
    let deny_unresolved =
        compiled_or.evaluate_single(&reader, AuthzAction::Execute, &op_no_space, &clean_ctx);
    assert_eq!(
        deny_unresolved.decision,
        DecisionKind::Deny,
        "unguarded missing optional attribute in forbid must fail closed"
    );

    // 2) `forbid (...) when { resource.space != "public" }` when `space` is None must fail closed.
    let policy_ne = r#"
@id("permit-all-exec")
permit (principal, action == Action::"Execute", resource) when { principal.tenant == resource.tenant };

@id("forbid-non-public-space")
forbid (principal, action == Action::"Execute", resource) when {
    resource.space != "public"
};
"#;
    let compiled_ne = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_ne])
        .expect("ne-forbid policy compiles");
    let deny_ne =
        compiled_ne.evaluate_single(&reader, AuthzAction::Execute, &op_no_space, &clean_ctx);
    assert_eq!(deny_ne.decision, DecisionKind::Deny);
    assert!(
        deny_ne
            .determining_policies
            .iter()
            .any(|id| id == "forbid-non-public-space")
    );

    // 2b) Negated unguarded optional attribute in `permit` (`!(resource.space == "secret")`)
    // when `space` is None must also fail closed (`Deny`), never inverting `None` to `true`.
    let policy_neg_permit = r#"
@id("permit-unguarded-not-secret")
permit (principal, action == Action::"Execute", resource) when {
    principal.tenant == resource.tenant && !(resource.space == "secret")
};
"#;
    let compiled_neg_permit =
        CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_neg_permit])
            .expect("negated permit policy compiles");
    assert_eq!(
        compiled_neg_permit
            .evaluate_single(&reader, AuthzAction::Execute, &op_no_space, &clean_ctx)
            .decision,
        DecisionKind::Deny
    );

    // 3) Proper `has` guard `(resource has space) && resource.space == "secret_docs"` allows
    // resources with `space: None` and `space: Some("public_docs")`, while denying `"secret_docs"`.
    let policy_has = r#"
@id("permit-non-secret")
permit (
    principal,
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant
        && (!(resource has space) || resource.space != "secret_docs")
};

@id("forbid-secret-space")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    (resource has space) && resource.space == "secret_docs"
};
"#;
    let compiled_has = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_has])
        .expect("has-guarded policy must compile");
    assert_eq!(
        compiled_has
            .evaluate_single(&reader, AuthzAction::Execute, &op_no_space, &clean_ctx)
            .decision,
        DecisionKind::Allow
    );
    let space_public = ResourceAttributes::embedding_space(
        "public_docs",
        acme.clone(),
        "vec_main",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    assert_eq!(
        compiled_has
            .evaluate_single(&reader, AuthzAction::Execute, &space_public, &clean_ctx)
            .decision,
        DecisionKind::Allow
    );
    let space_secret = ResourceAttributes::embedding_space(
        "secret_docs",
        acme,
        "vec_main",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    let deny_secret =
        compiled_has.evaluate_single(&reader, AuthzAction::Execute, &space_secret, &clean_ctx);
    assert_eq!(deny_secret.decision, DecisionKind::Deny);
    assert!(
        deny_secret
            .determining_policies
            .iter()
            .any(|id| id == "forbid-secret-space")
    );
}

// spec: FLOW-007, SEC-020, SEC-022, SEC-023, INV-04
#[test]
fn cedar_like_operator_patterns_escapes_precedence_and_fail_closed() {
    let acme = tenant("acme");
    let mut reader = Principal::new("reader-1", PrincipalKind::Agent, acme.clone());
    reader.scopes.insert("read:customers".to_owned());
    let ctx = AuthzContext::minimal(acme.clone());

    // 1. E2E FLOW-007 & SEC-023 pattern: `!(resource.id like "*orders*")` and `resource.id like "*customers*"`.
    let policy_flow007 = r#"
@id("permit-customers-not-orders")
permit (
    principal,
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant
        && principal.scopes.contains("read:customers")
        && !(resource.id like "*orders*")
};

@id("forbid-orders-like")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id like "*orders*"
};
"#;
    let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_flow007])
        .expect("like policy should compile");

    let customers_op = ResourceAttributes::operation(
        "shop.customers",
        acme.clone(),
        "shop",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    let orders_op = ResourceAttributes::operation(
        "shop.orders",
        acme.clone(),
        "shop",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    assert_eq!(
        compiled
            .evaluate_single(&reader, AuthzAction::Execute, &customers_op, &ctx)
            .decision,
        DecisionKind::Allow
    );
    let denied = compiled.evaluate_single(&reader, AuthzAction::Execute, &orders_op, &ctx);
    assert_eq!(denied.decision, DecisionKind::Deny);
    assert!(
        denied
            .determining_policies
            .contains(&"forbid-orders-like".to_owned())
    );

    // 2. Escapes: `\*` matches literal `*`, `\\*` matches literal `\` followed by wildcard, `?` is literal.
    let escape_policy = r#"
@id("permit-escaped-star")
permit (principal, action == Action::"Execute", resource) when {
    resource.id like "file\*.txt"
};
@id("permit-escaped-backslash-star")
permit (principal, action == Action::"Execute", resource) when {
    resource.id like "dir\\*.log"
};
@id("permit-literal-question")
permit (principal, action == Action::"Execute", resource) when {
    resource.id like "item?1"
};
@id("permit-multi-star-utf8")
permit (principal, action == Action::"Execute", resource) when {
    resource.id like "a*b*c" || resource.id like "café*订单"
};
"#;
    let compiled_esc = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[escape_policy])
        .expect("escape policy compiles");
    let check_id = |id: &str| {
        let res = ResourceAttributes::operation(
            id,
            acme.clone(),
            "b",
            TrustTier::T0,
            SideEffectLevel::None,
        );
        compiled_esc
            .evaluate_single(&reader, AuthzAction::Execute, &res, &ctx)
            .decision
            == DecisionKind::Allow
    };
    assert!(check_id("file*.txt"));
    assert!(!check_id("file123.txt"));
    assert!(check_id("dir\\anything.log"));
    assert!(check_id("dir\\.log"));
    assert!(!check_id("dir/anything.log"));
    assert!(check_id("item?1"));
    assert!(!check_id("itemX1"));
    assert!(check_id("a_mid_b_end_c"));
    assert!(!check_id("a"));
    assert!(check_id("café_123_订单"));
    assert!(!check_id("café_123_order"));

    // 3. No-overlap check: `"a*a"` must NOT match `"a"`.
    let overlap_pol = r#"
permit (principal, action == Action::"Execute", resource) when { resource.id like "a*a" };
"#;
    let compiled_overlap =
        CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[overlap_pol]).expect("compiles");
    let res_a =
        ResourceAttributes::operation("a", acme.clone(), "b", TrustTier::T0, SideEffectLevel::None);
    let res_aa = ResourceAttributes::operation(
        "aa",
        acme.clone(),
        "b",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    assert_eq!(
        compiled_overlap
            .evaluate_single(&reader, AuthzAction::Execute, &res_a, &ctx)
            .decision,
        DecisionKind::Deny
    );
    assert_eq!(
        compiled_overlap
            .evaluate_single(&reader, AuthzAction::Execute, &res_aa, &ctx)
            .decision,
        DecisionKind::Allow
    );

    // 4. Optional attribute `resource.space` (`None`) fails closed in both `permit` and `forbid`.
    let space_like_pol = r#"
@id("permit-all")
permit (principal, action == Action::"Execute", resource) when { principal.tenant == resource.tenant };
@id("forbid-space-like")
forbid (principal, action == Action::"Execute", resource) when { resource.space like "*secret*" };
"#;
    let compiled_space =
        CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[space_like_pol]).expect("compiles");
    assert_eq!(
        compiled_space
            .evaluate_single(&reader, AuthzAction::Execute, &customers_op, &ctx)
            .decision,
        DecisionKind::Deny
    );

    // 5. Invalid syntax/type/escapes rejected at compile time.
    for bad in [
        r#"permit (principal, action, resource) when { !resource.id like "*a*" };"#,
        r#"permit (principal, action, resource) when { context.riskScore like "*1*" };"#,
        r#"permit (principal, action, resource) when { resource.id like resource.branch };"#,
        r#"permit (principal, action, resource) when { resource.id like ("*a*") };"#,
        r#"permit (principal, action, resource) when { resource.id like 123 };"#,
        r#"permit (principal, action, resource) when { resource.id like "bad\q" };"#,
        r#"permit (principal, action, resource) when { resource.id like "bad\?" };"#,
    ] {
        let err = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[bad])
            .expect_err("invalid like policy must fail compilation");
        assert_eq!(err.code(), ErrorCode::ValidationError, "bad policy: {bad}");
    }
}

// spec: OPT-009, INV-01, INV-04
#[test]
fn opt_009_equivalence_class_batch_matches_exact_evaluation_bit_for_bit() {
    use super::ResourceEquivalenceKey;

    let compiled = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, AUTO_APPROVE_POLICY],
    )
    .expect("built-in policies should compile");
    assert!(
        !compiled.has_per_resource_id_predicate(),
        "default built-in policies must be eligible for equivalence-class partial evaluation"
    );

    let acme = tenant("acme");
    let beta = tenant("beta");
    let mut resources = Vec::new();
    let mut idx = 0_usize;
    for kind in [
        ResourceKind::Operation,
        ResourceKind::Element,
        ResourceKind::EmbeddingSpace,
        ResourceKind::Branch,
    ] {
        for ten in [acme.clone(), beta.clone()] {
            for trust in [TrustTier::T0, TrustTier::T1, TrustTier::T2] {
                for se in [
                    SideEffectLevel::None,
                    SideEffectLevel::Reversible,
                    SideEffectLevel::Irreversible,
                ] {
                    for status in [
                        BranchStatus::Active,
                        BranchStatus::Quarantined,
                        BranchStatus::Disabled,
                    ] {
                        for space in [None, Some("docs_public".to_owned())] {
                            idx += 1;
                            resources.push(ResourceAttributes {
                                kind,
                                id: format!("res.{idx}"),
                                tenant: ten.clone(),
                                trust,
                                side_effect: se,
                                group: if idx.is_multiple_of(2) {
                                    "grp-a".to_owned()
                                } else {
                                    "grp-b".to_owned()
                                },
                                branch: if idx.is_multiple_of(3) {
                                    "commerce".to_owned()
                                } else {
                                    "crm".to_owned()
                                },
                                classification: if idx.is_multiple_of(5) {
                                    "pii".to_owned()
                                } else {
                                    "normal".to_owned()
                                },
                                status,
                                requester: format!("requester-{idx}"),
                                space,
                            });
                        }
                    }
                }
            }
        }
    }
    // Duplicate equivalence classes with distinct `id` and `requester` values exercise caching.
    let mut dup = resources[0].clone();
    dup.id = "res.dup.id".to_owned();
    dup.requester = "other-requester".to_owned();
    resources.push(dup);

    let anon = Principal::new("anon-1", PrincipalKind::Agent, acme.clone());
    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let operator =
        principal_with_groups("op-1", PrincipalKind::Human, acme.clone(), &["operators"]);
    let mut delegated_op = operator.clone();
    delegated_op.delegation.push(ActorRef {
        id: "human-readonly".to_owned(),
        kind: PrincipalKind::Human,
    });
    delegated_op.attrs.insert(
        "delegator:human-readonly:groups".to_owned(),
        AttrValue::List(vec!["agents-readonly".to_owned()]),
    );
    let mut super_admin =
        principal_with_groups("admin-1", PrincipalKind::Human, acme.clone(), &["admins"]);
    super_admin.scopes.insert("admin:impersonate".to_owned());

    let clean_ctx = AuthzContext::minimal(acme.clone());
    let mut approved_ctx = AuthzContext::minimal(acme);
    approved_ctx.approved = true;
    approved_ctx.approver_is_different = true;
    approved_ctx.risk_score = 100;

    for principal in [&anon, &reader, &operator, &delegated_op, &super_admin] {
        for action in [
            AuthzAction::Discover,
            AuthzAction::Execute,
            AuthzAction::Mutate,
        ] {
            for ctx in [&clean_ctx, &approved_ctx] {
                let exact: Vec<_> = resources
                    .iter()
                    .map(|r| compiled.evaluate_principal(principal, action, r, ctx))
                    .collect();
                let batched = compiled.evaluate_batch_by_class(principal, action, &resources, ctx);
                assert_eq!(batched, exact);
            }
        }
    }

    // Direct `evaluate_equivalence_class` matches exact evaluation bit-for-bit.
    let key = ResourceEquivalenceKey::from_resource(&resources[0]);
    let eq_res = compiled
        .evaluate_equivalence_class(&reader, AuthzAction::Execute, &key, &clean_ctx)
        .expect("equivalence class evaluation must be enabled");
    let exact_res =
        compiled.evaluate_principal(&reader, AuthzAction::Execute, &resources[0], &clean_ctx);
    assert_eq!(eq_res, exact_res);
}

// spec: OPT-009, OPT-001, INV-04
#[test]
fn opt_009_per_resource_identity_predicates_disable_equivalence_shortcut_and_fall_back() {
    let acme = tenant("acme");
    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let ctx = AuthzContext::minimal(acme.clone());

    let cases: &[(&str, &str, ResourceAttributes, ResourceAttributes)] = &[
        (
            "resource.id eq",
            r#"permit (principal, action == Action::"Execute", resource) when { resource.id == "allowed.op" };"#,
            ResourceAttributes::operation(
                "allowed.op",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
            ResourceAttributes::operation(
                "denied.op",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
        ),
        (
            "resource.id like",
            r#"permit (principal, action == Action::"Execute", resource) when { resource.id like "*allowed*" };"#,
            ResourceAttributes::operation(
                "svc.allowed",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
            ResourceAttributes::operation(
                "svc.denied",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
        ),
        (
            "resource.requester",
            r#"permit (principal, action == Action::"Execute", resource is Approval) when { resource.requester == principal.id };"#,
            ResourceAttributes {
                kind: ResourceKind::Approval,
                requester: "agent-reader".to_owned(),
                ..ResourceAttributes::operation(
                    "appr.1",
                    acme.clone(),
                    "gov",
                    TrustTier::T0,
                    SideEffectLevel::None,
                )
            },
            ResourceAttributes {
                kind: ResourceKind::Approval,
                requester: "other-user".to_owned(),
                ..ResourceAttributes::operation(
                    "appr.1",
                    acme.clone(),
                    "gov",
                    TrustTier::T0,
                    SideEffectLevel::None,
                )
            },
        ),
        (
            "resource has id",
            r#"permit (principal, action == Action::"Execute", resource) when { resource has id && resource.id == "ok" };"#,
            ResourceAttributes::operation(
                "ok",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
            ResourceAttributes::operation(
                "no",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
        ),
        (
            "head resource == entity",
            r#"permit (principal, action == Action::"Execute", resource == Operation::"allowed.op");"#,
            ResourceAttributes::operation(
                "allowed.op",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
            ResourceAttributes::operation(
                "denied.op",
                acme.clone(),
                "commerce",
                TrustTier::T0,
                SideEffectLevel::None,
            ),
        ),
        (
            "head resource in Branch",
            r#"permit (principal, action == Action::"Execute", resource in Branch::"commerce");"#,
            ResourceAttributes {
                kind: ResourceKind::Branch,
                ..ResourceAttributes::operation(
                    "commerce",
                    acme.clone(),
                    "",
                    TrustTier::T0,
                    SideEffectLevel::None,
                )
            },
            ResourceAttributes {
                kind: ResourceKind::Branch,
                ..ResourceAttributes::operation(
                    "other",
                    acme.clone(),
                    "",
                    TrustTier::T0,
                    SideEffectLevel::None,
                )
            },
        ),
        (
            "when bare resource in Branch",
            r#"permit (principal, action == Action::"Execute", resource) when { resource in Branch::"commerce" };"#,
            ResourceAttributes {
                kind: ResourceKind::Branch,
                ..ResourceAttributes::operation(
                    "commerce",
                    acme.clone(),
                    "",
                    TrustTier::T0,
                    SideEffectLevel::None,
                )
            },
            ResourceAttributes {
                kind: ResourceKind::Branch,
                ..ResourceAttributes::operation(
                    "other",
                    acme,
                    "",
                    TrustTier::T0,
                    SideEffectLevel::None,
                )
            },
        ),
    ];

    for (label, policy_src, allowed_res, denied_res) in cases {
        let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src])
            .expect("identity policy must compile");
        assert!(
            compiled.has_per_resource_id_predicate(),
            "{label}: must detect per-resource identity predicate"
        );
        let key = super::ResourceEquivalenceKey::from_resource(allowed_res);
        assert_eq!(
            compiled.evaluate_equivalence_class(&reader, AuthzAction::Execute, &key, &ctx),
            None,
            "{label}: evaluate_equivalence_class must fail closed (None)"
        );
        let batch = compiled.evaluate_batch_by_class(
            &reader,
            AuthzAction::Execute,
            &[allowed_res.clone(), denied_res.clone()],
            &ctx,
        );
        assert_eq!(
            batch[0].decision,
            DecisionKind::Allow,
            "{label}: allowed resource"
        );
        assert_eq!(
            batch[1].decision,
            DecisionKind::Deny,
            "{label}: denied resource"
        );
    }
}

// spec: OPT-009, INV-04
#[test]
fn opt_009_evaluate_decisions_by_class_matches_exact_evaluation_and_fallback() {
    let compiled = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, AUTO_APPROVE_POLICY],
    )
    .expect("built-in policies should compile");
    assert!(!compiled.has_per_resource_id_predicate());

    let acme = tenant("acme");
    let beta = tenant("beta");
    let mut resources = Vec::with_capacity(256);
    for i in 0..256_usize {
        let cls = i % 32;
        let ten = if cls & 1 == 0 {
            acme.clone()
        } else {
            beta.clone()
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
            format!("op.{i:04}"),
            ten,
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
        r.requester = format!("req_{i}");
        resources.push(r);
    }

    let reader = principal_with_groups(
        "agent-reader",
        PrincipalKind::Agent,
        acme.clone(),
        &["agents-readonly"],
    );
    let mut delegated_op =
        principal_with_groups("op-1", PrincipalKind::Human, acme.clone(), &["operators"]);
    delegated_op.delegation.push(ActorRef {
        id: "human-readonly".to_owned(),
        kind: PrincipalKind::Human,
    });
    delegated_op.attrs.insert(
        "delegator:human-readonly:groups".to_owned(),
        AttrValue::List(vec!["agents-readonly".to_owned()]),
    );
    let ctx = AuthzContext::minimal(acme.clone());

    assert!(
        compiled
            .evaluate_decisions_by_class(&reader, AuthzAction::Execute, &[], &ctx)
            .is_empty()
    );

    for principal in [&reader, &delegated_op] {
        for action in [
            AuthzAction::Discover,
            AuthzAction::Execute,
            AuthzAction::Mutate,
        ] {
            let exact: Vec<DecisionKind> = resources
                .iter()
                .map(|r| {
                    compiled
                        .evaluate_principal(principal, action, r, &ctx)
                        .decision
                })
                .collect();
            let fast = compiled.evaluate_decisions_by_class(principal, action, &resources, &ctx);
            assert_eq!(fast, exact);
        }
    }

    // Per-resource identity predicate triggers exact fallback.
    let id_policy = r#"
permit (principal, action == Action::"Execute", resource) when {
    resource.id == "allowed.op"
};
"#;
    let compiled_id =
        CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[id_policy]).expect("policy compiles");
    assert!(compiled_id.has_per_resource_id_predicate());
    let pair = [
        ResourceAttributes::operation(
            "allowed.op",
            acme.clone(),
            "commerce",
            TrustTier::T0,
            SideEffectLevel::None,
        ),
        ResourceAttributes::operation(
            "denied.op",
            acme,
            "commerce",
            TrustTier::T0,
            SideEffectLevel::None,
        ),
    ];
    let fallback =
        compiled_id.evaluate_decisions_by_class(&reader, AuthzAction::Execute, &pair, &ctx);
    assert_eq!(fallback, vec![DecisionKind::Allow, DecisionKind::Deny]);
}
