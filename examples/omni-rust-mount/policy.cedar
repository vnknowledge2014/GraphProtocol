// Companion Cedar policy for `examples/omni-rust-mount/gap.toml`.
// Compiled and validated against `policies/schema.cedarschema` (`SEC-020`..`SEC-022`, `INV-04`).

@id("permit-omni-rust-tenant-read")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse"],
    resource
) when {
    principal.scopes.contains("read")
        && resource has tenant
        && principal.tenant == resource.tenant
        && resource has trust
        && (resource.trust == "T0" || resource.trust == "T1" || resource.trust == "T2")
};

// Hard-deny automated upstream Rust PR/issue submission; local drafts remain human-reviewed.
@id("forbid-omni-rust-upstream-submit")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    (resource has id
        && (resource.id == "upstream.submit"
            || resource.id == "omni_rust_upstream.submit"
            || resource.id == "omni_rust_upstream.auto_pr"
            || resource.id == "auto_pr"
            || resource.id == "submit"))
        || (resource has group && resource.group == "upstream-submit")
};

// Deny mutations on untrusted T2 resources.
@id("forbid-omni-rust-t2-mutate")
forbid (
    principal,
    action == Action::"Mutate",
    resource
) when {
    resource has trust && resource.trust == "T2"
};

// Require distinct dual human approval for irreversible or unknown side-effect mutations.
@id("forbid-omni-rust-irreversible-unapproved")
forbid (
    principal,
    action == Action::"Mutate",
    resource
) when {
    resource has sideEffect
        && (resource.sideEffect == "IRREVERSIBLE" || resource.sideEffect == "UNKNOWN")
        && !(context.approved && context.approverIsDifferent)
        && !context.isCompensation
};

// Block all access to quarantined or disabled resources.
@id("forbid-omni-rust-quarantined-or-disabled")
forbid (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    resource has status && (resource.status == "QUARANTINED" || resource.status == "DISABLED")
};
