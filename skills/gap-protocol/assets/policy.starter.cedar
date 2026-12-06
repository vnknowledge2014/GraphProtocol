// GAP starter Cedar policy (default-deny; forbid overrides permit; spec/07-security.md)

@id("permit-agent-readonly-same-tenant")
permit (
    principal in Group::"agents-readonly",
    action in [Action::"Discover", Action::"Execute", Action::"Traverse"],
    resource
) when {
    resource.sideEffect == "NONE"
        && resource.trust != "T2"
        && resource.status == "ACTIVE"
        && principal.tenant == resource.tenant
};

@id("permit-operator-approved-mutations")
permit (
    principal in Group::"operators",
    action in [Action::"Discover", Action::"Execute", Action::"Traverse", Action::"Mutate"],
    resource
) when {
    principal.tenant == resource.tenant
        && resource.trust != "T2"
};

@id("forbid-cross-tenant")
forbid (
    principal,
    action,
    resource
) when {
    principal.tenant != resource.tenant
        && !(principal.scopes.contains("admin:impersonate"))
};

@id("forbid-unapproved-irreversible-mutation")
forbid (
    principal,
    action == Action::"Mutate",
    resource
) when {
    (resource.sideEffect == "IRREVERSIBLE" || resource.sideEffect == "UNKNOWN")
        && !(context.approved && context.approverIsDifferent)
        && !context.isCompensation
};
