//! Touched GraphQL surface collection, schema field lookup, directive evaluation, and JSON projection.

use super::*;

pub(super) struct SurfaceBuildCtx<'a> {
    pub(super) request_id: &'a str,
    pub(super) principal: &'a Principal,
    pub(super) snapshot: &'a Snapshot,
}

pub(super) fn build_touched_surface_for_op(
    req: &AuthzRequest,
    validated: &ValidatedOperation,
    coerced_vars: &Map<String, Value>,
) -> (TouchedPlanSurface, Vec<SurfaceFieldMeta>) {
    let ctx = SurfaceBuildCtx {
        request_id: &req.request_id,
        principal: &req.principal,
        snapshot: req.snapshot.as_ref(),
    };
    build_touched_surface_for_op_ctx(&ctx, validated, coerced_vars)
}

pub(super) fn build_touched_surface_for_op_ctx(
    req: &SurfaceBuildCtx<'_>,
    validated: &ValidatedOperation,
    coerced_vars: &Map<String, Value>,
) -> (TouchedPlanSurface, Vec<SurfaceFieldMeta>) {
    let mut fields = Vec::new();
    let mut meta = Vec::new();
    let Some(op) = validated.operation() else {
        return (
            TouchedPlanSurface {
                request_id: req.request_id.to_owned(),
                operation_kind: OpKind::Query,
                plan_policy_version: req.snapshot.policy_version,
                fields,
            },
            meta,
        );
    };

    let (root_type_name, op_kind) = match op.operation_type {
        OperationType::Query => (
            req.snapshot
                .schema
                .schema_definition
                .query
                .as_ref()
                .map_or("Query", |n| n.as_str()),
            OpKind::Query,
        ),
        OperationType::Mutation => (
            req.snapshot
                .schema
                .schema_definition
                .mutation
                .as_ref()
                .map_or("Mutation", |n| n.as_str()),
            OpKind::Mutation,
        ),
        OperationType::Subscription => (
            req.snapshot
                .schema
                .schema_definition
                .subscription
                .as_ref()
                .map_or("Subscription", |n| n.as_str()),
            OpKind::Subscription,
        ),
    };

    let empty_remap = BTreeMap::new();
    collect_surface_fields(
        req,
        validated,
        &op.selection_set.selections,
        root_type_name,
        "",
        "",
        &[],
        true,
        None,
        &empty_remap,
        coerced_vars,
        &mut BTreeSet::new(),
        &mut fields,
        &mut meta,
    );

    (
        TouchedPlanSurface {
            request_id: req.request_id.to_owned(),
            operation_kind: op_kind,
            plan_policy_version: req.snapshot.policy_version,
            fields,
        },
        meta,
    )
}

pub(super) fn resolve_join_target_type<'a>(
    schema: &'a apollo_compiler::Schema,
    edge: &gap_core::joingraph::JoinEdge,
) -> Option<&'a str> {
    let query_root = schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let op_name = edge.target_operation.name();
    let fd = lookup_schema_field(schema, query_root, op_name).or_else(|| {
        let prefixed = format!("{}_{op_name}", edge.target_operation.branch().as_str());
        lookup_schema_field(schema, query_root, &prefixed)
    })?;
    Some(fd.ty.inner_named_type().as_str())
}

pub(super) fn lookup_join_edge_with_remap<'a>(
    joins: &'a gap_core::joingraph::JoinGraph,
    parent_type: &str,
    field_name: &str,
    join_stub_remap: &BTreeMap<String, String>,
) -> Option<&'a gap_core::joingraph::JoinEdge> {
    joins.lookup(parent_type, field_name).or_else(|| {
        join_stub_remap.iter().find_map(|(stub, target)| {
            (target == parent_type)
                .then(|| joins.lookup(stub, field_name))
                .flatten()
        })
    })
}

pub(super) fn extract_branch_uid_from_interface(
    schema: &apollo_compiler::Schema,
    iface_name: &str,
    field_def: Option<&apollo_compiler::Node<FieldDefinition>>,
) -> Option<BranchUid> {
    if let Some(fd) = field_def
        && let Some(dir) = fd.directives.get("branch")
        && let Some(arg) = dir.specified_argument_by_name("uid")
        && let AstValue::String(raw_uid) = &**arg
        && let Ok(uid) = BranchUid::parse(raw_uid)
    {
        return Some(uid);
    }
    if let Some(ExtendedType::Interface(iface)) = schema.types.get(iface_name)
        && let Some(dir) = iface.directives.get("branch")
        && let Some(arg) = dir.specified_argument_by_name("uid")
        && let AstValue::String(raw_uid) = &**arg
        && let Ok(uid) = BranchUid::parse(raw_uid)
    {
        return Some(uid);
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_surface_field_entries(
    req: &SurfaceBuildCtx<'_>,
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    parent_type: &str,
    fname: &str,
    response_path: &str,
    schema_path: &str,
    schema_path_prefix: &str,
    segments: &[SurfacePathSegment],
    included: bool,
    active_space: Option<&str>,
    field_def: Option<&apollo_compiler::Node<FieldDefinition>>,
    join_edge: Option<&gap_core::joingraph::JoinEdge>,
    out: &mut Vec<TouchedFieldRef>,
    meta_out: &mut Vec<SurfaceFieldMeta>,
) {
    let nullable = field_def.is_none_or(|fd| !fd.ty.is_non_null());
    let classification = field_def
        .map(field_classification)
        .unwrap_or(FieldClassification::Normal);

    let coord = FieldCoordinate::new(parent_type, fname);
    let owner_uid = req.snapshot.ownership.owner(&coord).or_else(|| {
        extract_branch_uid_from_interface(&req.snapshot.schema, parent_type, field_def)
    });
    let branch_desc = owner_uid.and_then(|uid| req.snapshot.branches.get(&uid));
    let non_join_joined_rhs = owner_uid.is_some() && !schema_path_prefix.is_empty();

    let is_vector_branch = branch_desc.is_some_and(|b| b.endpoint.transport == "vector")
        || fname.ends_with("searchVectors")
        || fname.ends_with("getPoints")
        || fname.ends_with("upsertPoints")
        || fname.ends_with("deletePoints")
        || fname.ends_with("searchByText");

    let mut entries_to_push: Vec<(ResourceAttributes, bool)> = Vec::new();

    if let Some(edge) = join_edge {
        let lhs_bd = branch_desc.or_else(|| req.snapshot.branches.get(&edge.source_branch));
        if let Some(bd) = lhs_bd {
            let op_desc = bd
                .operations
                .iter()
                .find(|o| o.id.name() == fname || o.id.as_str() == fname);
            let side_effect = op_desc.map_or_else(
                || {
                    if parent_type == "Mutation" {
                        SideEffectLevel::Irreversible
                    } else {
                        SideEffectLevel::None
                    }
                },
                |o| o.side_effect.level,
            );
            let op_id = op_desc.map_or_else(
                || format!("{}.{fname}", bd.id.as_str()),
                |o| o.id.as_str().to_owned(),
            );
            let mut r = ResourceAttributes::operation(
                op_id,
                req.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            r.status = bd.status;
            if let Some(od) = op_desc {
                r.group = od.group.to_string();
            }
            let r_group = r.group.clone();
            entries_to_push.push((r, false));
            if !is_vector_branch
                && parent_type != bd.id.as_str()
                && !matches!(parent_type, "Query" | "Mutation" | "Subscription")
            {
                let mut type_r = ResourceAttributes::operation(
                    format!("{parent_type}.{fname}"),
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                );
                type_r.status = bd.status;
                type_r.group = r_group.clone();
                entries_to_push.push((type_r, false));
            }
            if !is_vector_branch
                && edge.source_type != parent_type
                && edge.source_type != bd.id.as_str()
                && !matches!(
                    edge.source_type.as_str(),
                    "Query" | "Mutation" | "Subscription"
                )
            {
                let mut src_r = ResourceAttributes::operation(
                    format!("{}.{fname}", edge.source_type),
                    req.principal.tenant.clone(),
                    bd.id.as_str(),
                    bd.trust,
                    side_effect,
                );
                src_r.status = bd.status;
                src_r.group = r_group;
                entries_to_push.push((src_r, false));
            }
        } else {
            entries_to_push.push((
                ResourceAttributes::operation(
                    format!("{parent_type}.{fname}"),
                    req.principal.tenant.clone(),
                    parent_type,
                    TrustTier::T1,
                    if parent_type == "Mutation" {
                        SideEffectLevel::Irreversible
                    } else {
                        SideEffectLevel::None
                    },
                ),
                false,
            ));
        }

        let rhs_branch_id = edge.target_operation.branch();
        let rhs_res = if let Some(bd) = req
            .snapshot
            .branches
            .values()
            .find(|bd| bd.id == rhs_branch_id)
        {
            let op_desc = bd.operations.iter().find(|o| {
                o.id == edge.target_operation || o.id.name() == edge.target_operation.name()
            });
            let side_effect = op_desc.map_or(SideEffectLevel::None, |o| o.side_effect.level);
            let mut r = ResourceAttributes::operation(
                edge.target_operation.as_str().to_owned(),
                req.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            r.status = bd.status;
            if let Some(od) = op_desc {
                r.group = od.group.to_string();
            }
            r
        } else {
            let mut r = ResourceAttributes::operation(
                edge.target_operation.as_str().to_owned(),
                req.principal.tenant.clone(),
                rhs_branch_id.as_str(),
                TrustTier::T2,
                SideEffectLevel::None,
            );
            r.status = BranchStatus::Quarantined;
            r
        };
        entries_to_push.push((rhs_res, true));
    } else if let Some(bd) = branch_desc {
        let op_desc = bd
            .operations
            .iter()
            .find(|o| o.id.name() == fname || o.id.as_str() == fname);
        let side_effect = op_desc.map_or_else(
            || {
                if parent_type == "Mutation" {
                    SideEffectLevel::Irreversible
                } else {
                    SideEffectLevel::None
                }
            },
            |o| o.side_effect.level,
        );
        let op_id = op_desc.map_or_else(
            || format!("{}.{fname}", bd.id.as_str()),
            |o| o.id.as_str().to_owned(),
        );
        let mut r = ResourceAttributes::operation(
            op_id,
            req.principal.tenant.clone(),
            bd.id.as_str(),
            bd.trust,
            side_effect,
        );
        r.status = bd.status;
        if let Some(od) = op_desc {
            r.group = od.group.to_string();
        }
        let r_group = r.group.clone();
        entries_to_push.push((r, non_join_joined_rhs));
        if !is_vector_branch
            && parent_type != bd.id.as_str()
            && !matches!(parent_type, "Query" | "Mutation" | "Subscription")
        {
            let mut type_r = ResourceAttributes::operation(
                format!("{parent_type}.{fname}"),
                req.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                side_effect,
            );
            type_r.status = bd.status;
            type_r.group = r_group;
            entries_to_push.push((type_r, non_join_joined_rhs));
        }
    } else {
        entries_to_push.push((
            ResourceAttributes::operation(
                format!("{parent_type}.{fname}"),
                req.principal.tenant.clone(),
                parent_type,
                TrustTier::T1,
                if parent_type == "Mutation" {
                    SideEffectLevel::Irreversible
                } else {
                    SideEffectLevel::None
                },
            ),
            non_join_joined_rhs,
        ));
    }

    let apply_cls = |res: &mut ResourceAttributes| {
        if classification == FieldClassification::Pii {
            res.classification = "pii".to_owned();
        } else if classification == FieldClassification::Confidential {
            res.classification = "confidential".to_owned();
        }
    };

    for (mut res, entry_joined_rhs) in entries_to_push {
        apply_cls(&mut res);
        if is_vector_branch && let Some(space_name) = active_space {
            let mut space_res = ResourceAttributes::embedding_space(
                space_name,
                req.principal.tenant.clone(),
                res.branch.clone(),
                res.trust,
                res.side_effect,
            );
            space_res.status = res.status;
            space_res.group = res.group.clone();
            space_res.classification = res.classification.clone();
            out.push(TouchedFieldRef {
                path: response_path.to_owned(),
                type_name: parent_type.to_owned(),
                field_name: fname.to_owned(),
                nullable,
                joined_rhs: entry_joined_rhs,
                classification,
                resource: space_res,
            });
            meta_out.push(SurfaceFieldMeta {
                response_path: response_path.to_owned(),
                schema_path: schema_path.to_owned(),
                segments: segments.to_vec(),
                type_name: parent_type.to_owned(),
                field_name: fname.to_owned(),
                included,
            });
        }
        out.push(TouchedFieldRef {
            path: response_path.to_owned(),
            type_name: parent_type.to_owned(),
            field_name: fname.to_owned(),
            nullable,
            joined_rhs: entry_joined_rhs,
            classification,
            resource: res,
        });
        meta_out.push(SurfaceFieldMeta {
            response_path: response_path.to_owned(),
            schema_path: schema_path.to_owned(),
            segments: segments.to_vec(),
            type_name: parent_type.to_owned(),
            field_name: fname.to_owned(),
            included,
        });
    }
    let _ = field;
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_surface_fields(
    req: &SurfaceBuildCtx<'_>,
    validated: &ValidatedOperation,
    selections: &[Selection],
    parent_type: &str,
    response_path_prefix: &str,
    schema_path_prefix: &str,
    segments_prefix: &[SurfacePathSegment],
    parent_included: bool,
    inherited_space: Option<&str>,
    join_stub_remap: &BTreeMap<String, String>,
    coerced_vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut Vec<TouchedFieldRef>,
    meta_out: &mut Vec<SurfaceFieldMeta>,
) {
    if !parent_included {
        return;
    }
    for sel in selections {
        match sel {
            Selection::InlineFragment(inline) => {
                let raw_next_ty = inline
                    .type_condition
                    .as_ref()
                    .map_or(parent_type, |tc| tc.as_str());
                let next_ty = join_stub_remap
                    .get(raw_next_ty)
                    .map_or(raw_next_ty, String::as_str);
                let next_included = parent_included
                    && selection_directives_included(&inline.directives, coerced_vars);
                if !next_included {
                    continue;
                }
                collect_surface_fields(
                    req,
                    validated,
                    &inline.selection_set.selections,
                    next_ty,
                    response_path_prefix,
                    schema_path_prefix,
                    segments_prefix,
                    next_included,
                    inherited_space,
                    join_stub_remap,
                    coerced_vars,
                    visited_frags,
                    out,
                    meta_out,
                );
            }
            Selection::FragmentSpread(spread) => {
                if !selection_directives_included(&spread.directives, coerced_vars) {
                    continue;
                }
                let Some(frag) = validated.document.fragments.get(&spread.fragment_name) else {
                    continue;
                };
                if !selection_directives_included(&frag.directives, coerced_vars) {
                    continue;
                }
                let name = spread.fragment_name.as_str();
                let raw_next_ty = frag.type_condition().as_str();
                let next_ty = join_stub_remap
                    .get(raw_next_ty)
                    .map_or(raw_next_ty, String::as_str);
                let mut visit_key = format!(
                    "{parent_type}\0{next_ty}\0{response_path_prefix}\0{schema_path_prefix}\0{}\0{name}",
                    inherited_space.unwrap_or("")
                );
                for seg in segments_prefix {
                    visit_key.push('\0');
                    visit_key.push_str(&seg.parent_type);
                    visit_key.push('=');
                    visit_key.push_str(&seg.response_key);
                }
                visit_key.push('\x1f');
                for (k, v) in join_stub_remap {
                    visit_key.push('\0');
                    visit_key.push_str(k);
                    visit_key.push('=');
                    visit_key.push_str(v);
                }
                if visited_frags.insert(visit_key) {
                    collect_surface_fields(
                        req,
                        validated,
                        &frag.selection_set.selections,
                        next_ty,
                        response_path_prefix,
                        schema_path_prefix,
                        segments_prefix,
                        parent_included,
                        inherited_space,
                        join_stub_remap,
                        coerced_vars,
                        visited_frags,
                        out,
                        meta_out,
                    );
                }
            }
            Selection::Field(field) => {
                let fname = field.name.as_str();
                if fname.starts_with("__") {
                    continue;
                }
                let included = parent_included
                    && selection_directives_included(&field.directives, coerced_vars);
                if !included {
                    continue;
                }
                let response_key = field.alias.as_deref().unwrap_or(fname);
                let response_path = if response_path_prefix.is_empty() {
                    response_key.to_owned()
                } else {
                    format!("{response_path_prefix}.{response_key}")
                };
                let schema_path = if schema_path_prefix.is_empty() {
                    fname.to_owned()
                } else {
                    format!("{schema_path_prefix}.{fname}")
                };
                let mut next_segments = segments_prefix.to_vec();
                next_segments.push(SurfacePathSegment {
                    response_key: response_key.to_owned(),
                    parent_type: parent_type.to_owned(),
                });

                let field_def = lookup_schema_field(&req.snapshot.schema, parent_type, fname);
                let join_edge = lookup_join_edge_with_remap(
                    &req.snapshot.joins,
                    parent_type,
                    fname,
                    join_stub_remap,
                );
                let extracted_space = extract_vector_space_from_field(field, coerced_vars);
                let active_space = extracted_space.as_deref().or(inherited_space);

                push_surface_field_entries(
                    req,
                    field,
                    parent_type,
                    fname,
                    &response_path,
                    &schema_path,
                    schema_path_prefix,
                    &next_segments,
                    included,
                    active_space,
                    field_def,
                    join_edge,
                    out,
                    meta_out,
                );

                // `SEC-021`/`SEC-023`/`RUN-061`: When selecting fields directly on an `Interface`,
                // evaluate `@pii` and Cedar `Execute` policies on every concrete implementing
                // `Object` type so runtime `__typename` matching (or omitted-`__typename` fail-closed)
                // enforces implementor-specific policies.
                let mut impl_objects: Vec<(&str, &apollo_compiler::Node<FieldDefinition>)> =
                    Vec::new();
                if matches!(
                    req.snapshot.schema.types.get(parent_type),
                    Some(ExtendedType::Interface(_))
                ) {
                    for ext in req.snapshot.schema.types.values() {
                        if let ExtendedType::Object(obj) = ext
                            && schema_type_matches(
                                &req.snapshot.schema,
                                parent_type,
                                obj.name.as_str(),
                            )
                            && let Some(impl_fd) = obj.fields.get(fname)
                        {
                            impl_objects.push((obj.name.as_str(), &impl_fd.node));
                        }
                    }
                    impl_objects.sort_by_key(|(name, _)| *name);
                    for &(impl_ty, impl_fd) in &impl_objects {
                        let mut impl_segments = segments_prefix.to_vec();
                        impl_segments.push(SurfacePathSegment {
                            response_key: response_key.to_owned(),
                            parent_type: impl_ty.to_owned(),
                        });
                        let impl_join_edge = lookup_join_edge_with_remap(
                            &req.snapshot.joins,
                            impl_ty,
                            fname,
                            join_stub_remap,
                        );
                        push_surface_field_entries(
                            req,
                            field,
                            impl_ty,
                            fname,
                            &response_path,
                            &schema_path,
                            schema_path_prefix,
                            &impl_segments,
                            included,
                            active_space,
                            Some(impl_fd),
                            impl_join_edge,
                            out,
                            meta_out,
                        );
                    }
                }

                if !field.selection_set.selections.is_empty()
                    && let Some(fd) = field_def
                {
                    let stub_type = fd.ty.inner_named_type().as_str();
                    let rhs_target = join_edge
                        .and_then(|edge| resolve_join_target_type(&req.snapshot.schema, edge));
                    let child_type = rhs_target.unwrap_or(stub_type);
                    let mut next_remap = join_stub_remap.clone();
                    if let Some(target) = rhs_target
                        && target != stub_type
                    {
                        next_remap.insert(stub_type.to_owned(), target.to_owned());
                    }
                    collect_surface_fields(
                        req,
                        validated,
                        &field.selection_set.selections,
                        child_type,
                        &response_path,
                        &schema_path,
                        &next_segments,
                        included,
                        active_space,
                        &next_remap,
                        coerced_vars,
                        visited_frags,
                        out,
                        meta_out,
                    );
                    for &(impl_ty, impl_fd) in &impl_objects {
                        let impl_stub = impl_fd.ty.inner_named_type().as_str();
                        let impl_join_edge = lookup_join_edge_with_remap(
                            &req.snapshot.joins,
                            impl_ty,
                            fname,
                            join_stub_remap,
                        );
                        let impl_rhs_target = impl_join_edge
                            .and_then(|edge| resolve_join_target_type(&req.snapshot.schema, edge));
                        let impl_child = impl_rhs_target.unwrap_or(impl_stub);
                        if impl_child != child_type {
                            let mut impl_segments = segments_prefix.to_vec();
                            impl_segments.push(SurfacePathSegment {
                                response_key: response_key.to_owned(),
                                parent_type: impl_ty.to_owned(),
                            });
                            let mut impl_remap = join_stub_remap.clone();
                            if let Some(target) = impl_rhs_target
                                && target != impl_stub
                            {
                                impl_remap.insert(impl_stub.to_owned(), target.to_owned());
                            }
                            collect_surface_fields(
                                req,
                                validated,
                                &field.selection_set.selections,
                                impl_child,
                                &response_path,
                                &schema_path,
                                &impl_segments,
                                included,
                                active_space,
                                &impl_remap,
                                coerced_vars,
                                visited_frags,
                                out,
                                meta_out,
                            );
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn lookup_schema_field<'a>(
    schema: &'a apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> Option<&'a apollo_compiler::Node<FieldDefinition>> {
    match schema.types.get(type_name)? {
        ExtendedType::Object(obj) => obj.fields.get(field_name).map(|v| &**v),
        ExtendedType::Interface(iface) => iface.fields.get(field_name).map(|v| &**v),
        _ => None,
    }
}

pub(super) fn field_classification(
    fd: &apollo_compiler::Node<FieldDefinition>,
) -> FieldClassification {
    let has_pii = fd.directives.iter().any(|d| d.name.as_str() == "pii");
    if has_pii {
        return FieldClassification::Pii;
    }
    let has_auth = fd.directives.iter().any(|d| d.name.as_str() == "auth");
    if has_auth {
        return FieldClassification::Confidential;
    }
    FieldClassification::Normal
}

pub(super) fn directives_classification_str<'a>(
    directives: impl Iterator<Item = &'a apollo_compiler::ast::Directive>,
) -> String {
    let mut best: Option<String> = None;
    for dir in directives {
        if dir.name.as_str() == "pii" {
            return "pii".to_owned();
        }
        if best.is_none() && dir.name.as_str() == "auth" {
            let mut mapped = "confidential".to_owned();
            for arg in &dir.arguments {
                if arg.name.as_str() == "policy"
                    && let AstValue::String(p) = &*arg.value
                {
                    let lower = p.trim().to_ascii_lowercase();
                    if ActionRiskContribution::is_sensitive_classification(&lower) {
                        mapped = lower;
                        break;
                    }
                    if lower.contains("pii") {
                        mapped = "pii".to_owned();
                        break;
                    }
                    if lower.contains("confidential")
                        || lower.contains("restricted")
                        || lower.contains("secret")
                    {
                        mapped = "confidential".to_owned();
                        break;
                    }
                }
            }
            best = Some(mapped);
        }
    }
    best.unwrap_or_else(|| "normal".to_owned())
}

pub(super) fn field_and_return_type_classification_str(
    schema: &apollo_compiler::Schema,
    fd: &FieldDefinition,
) -> String {
    let field_class = directives_classification_str(fd.directives.iter().map(|d| &**d));
    if field_class != "normal" {
        return field_class;
    }
    let ret_ty = fd.ty.inner_named_type().as_str();
    match schema.types.get(ret_ty) {
        Some(ExtendedType::Object(obj)) => {
            directives_classification_str(obj.directives.iter().map(|d| &*d.node))
        }
        Some(ExtendedType::Interface(iface)) => {
            directives_classification_str(iface.directives.iter().map(|d| &*d.node))
        }
        Some(ExtendedType::Union(u)) => {
            directives_classification_str(u.directives.iter().map(|d| &*d.node))
        }
        _ => "normal".to_owned(),
    }
}

pub(super) fn lookup_branch_op_field<'a>(
    snapshot: &'a Snapshot,
    bd: &BranchDescriptor,
    od: &OperationDescriptor,
) -> Option<&'a FieldDefinition> {
    let root_ty = match od.kind {
        OpKind::Query => snapshot
            .schema
            .schema_definition
            .query
            .as_ref()
            .map_or("Query", |n| n.as_str()),
        OpKind::Mutation => snapshot
            .schema
            .schema_definition
            .mutation
            .as_ref()
            .map_or("Mutation", |n| n.as_str()),
        OpKind::Subscription => snapshot
            .schema
            .schema_definition
            .subscription
            .as_ref()
            .map_or("Subscription", |n| n.as_str()),
        OpKind::Task => return None,
    };
    let obj = snapshot.schema.get_object(root_ty)?;
    let underscored = format!("{}_{}", bd.id.as_str(), od.id.name());
    if let Some(fd) = obj.fields.get(underscored.as_str())
        && snapshot
            .ownership
            .owner(&FieldCoordinate::new(root_ty, underscored.as_str()))
            .is_none_or(|uid| uid == bd.uid)
    {
        return Some(fd);
    }
    if let Some(fd) = obj.fields.get(od.id.name())
        && snapshot
            .ownership
            .owner(&FieldCoordinate::new(root_ty, od.id.name()))
            .is_none_or(|uid| uid == bd.uid)
    {
        return Some(fd);
    }
    None
}

pub(super) fn ast_value_to_json(val: &AstValue, vars: &Map<String, Value>) -> Option<Value> {
    match val {
        AstValue::Null => Some(Value::Null),
        AstValue::Boolean(b) => Some(Value::Bool(*b)),
        AstValue::Int(i) => i.as_str().parse::<i64>().ok().map(Value::from),
        AstValue::Float(f) => f
            .try_to_f64()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
        AstValue::String(s) => Some(Value::String(s.to_string())),
        AstValue::Enum(e) => Some(Value::String(e.as_str().to_owned())),
        AstValue::Variable(v) => vars.get(v.as_str()).cloned(),
        AstValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ast_value_to_json(item, vars)?);
            }
            Some(Value::Array(out))
        }
        AstValue::Object(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                if let Some(jv) = ast_value_to_json(v, vars) {
                    map.insert(k.as_str().to_owned(), jv);
                }
            }
            Some(Value::Object(map))
        }
    }
}

pub(super) fn extract_vector_space_from_field(
    field: &apollo_compiler::Node<apollo_compiler::executable::Field>,
    vars: &Map<String, Value>,
) -> Option<String> {
    for arg in &field.arguments {
        let name = arg.name.as_str();
        if name == "space"
            && let Some(Value::String(s)) = ast_value_to_json(&arg.value, vars)
        {
            return Some(s);
        }
        if name == "input"
            && let Some(Value::Object(obj)) = ast_value_to_json(&arg.value, vars)
            && let Some(Value::String(s)) = obj.get("space")
        {
            return Some(s.clone());
        }
    }
    None
}

/// Converts a `serde::Serialize` coerced variables map into a `serde_json::Map`.
pub fn coerced_vars_map<T: serde::Serialize + ?Sized>(coerced: &T) -> Map<String, Value> {
    match serde_json::to_value(coerced) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// Evaluates GraphQL `@skip(if: Boolean!)` and `@include(if: Boolean!)` directives against
/// coerced request variables (`GQL-002`).
pub fn eval_ast_directives_included(
    directives: &apollo_compiler::executable::DirectiveList,
    vars: &Map<String, Value>,
) -> GapResult<bool> {
    let mut included = true;
    for dir in directives {
        let name = dir.name.as_str();
        if !matches!(name, "skip" | "include") {
            continue;
        }
        let cond = dir
            .arguments
            .iter()
            .find(|a| a.name.as_str() == "if")
            .and_then(|a| ast_value_to_json(&a.value, vars))
            .and_then(|v| v.as_bool())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("directive `@{name}` argument `if` must be non-null Boolean"),
                )
            })?;
        match name {
            "skip" if cond => included = false,
            "include" if !cond => included = false,
            _ => {}
        }
    }
    Ok(included)
}

/// Merged active GraphQL field selection after evaluating `@skip`/`@include` directives and
/// expanding inline/named fragments (`GQL-002`).
#[derive(Debug, Clone)]
pub struct CollectedGraphqlField<'a> {
    /// Schema field name.
    pub name: String,
    /// Response JSON key (`alias` if present, otherwise `name`).
    pub response_key: String,
    /// First matching AST field node (carries canonical arguments).
    pub field: &'a apollo_compiler::Node<apollo_compiler::executable::Field>,
    /// Merged child selections across repeated fields and fragments with the same `response_key`.
    pub child_selections: Vec<&'a Selection>,
}

pub(super) fn collect_active_graphql_fields_rec<'a>(
    schema: &apollo_compiler::Schema,
    doc: &'a apollo_compiler::executable::ExecutableDocument,
    parent_type: &str,
    selections: &[&'a Selection],
    vars: &Map<String, Value>,
    visited_frags: &mut BTreeSet<String>,
    out: &mut Vec<CollectedGraphqlField<'a>>,
) -> GapResult<()> {
    for &sel in selections {
        match sel {
            Selection::Field(f) => {
                if !eval_ast_directives_included(&f.directives, vars)? {
                    continue;
                }
                let name = f.name.as_str().to_owned();
                let response_key = f
                    .alias
                    .as_ref()
                    .map_or_else(|| name.clone(), |a| a.as_str().to_owned());
                if let Some(existing) = out
                    .iter_mut()
                    .find(|item| item.response_key == response_key && item.name == name)
                {
                    existing
                        .child_selections
                        .extend(f.selection_set.selections.iter());
                } else {
                    out.push(CollectedGraphqlField {
                        name,
                        response_key,
                        field: f,
                        child_selections: f.selection_set.selections.iter().collect(),
                    });
                }
            }
            Selection::InlineFragment(inline) => {
                if !eval_ast_directives_included(&inline.directives, vars)? {
                    continue;
                }
                if let Some(ref tc) = inline.type_condition {
                    let tc_str = tc.as_str();
                    if !schema_type_matches(schema, tc_str, parent_type)
                        && !schema_type_matches(schema, parent_type, tc_str)
                    {
                        continue;
                    }
                }
                let refs: Vec<&'a Selection> = inline.selection_set.selections.iter().collect();
                collect_active_graphql_fields_rec(
                    schema,
                    doc,
                    parent_type,
                    &refs,
                    vars,
                    visited_frags,
                    out,
                )?;
            }
            Selection::FragmentSpread(spread) => {
                if !eval_ast_directives_included(&spread.directives, vars)? {
                    continue;
                }
                let fname = spread.fragment_name.as_str();
                let visit_key = format!("{parent_type}\0{fname}");
                if visited_frags.insert(visit_key)
                    && let Some(frag) = doc.fragments.get(&spread.fragment_name)
                    && eval_ast_directives_included(&frag.directives, vars)?
                {
                    let tc_str = frag.type_condition().as_str();
                    if schema_type_matches(schema, tc_str, parent_type)
                        || schema_type_matches(schema, parent_type, tc_str)
                    {
                        let refs: Vec<&'a Selection> =
                            frag.selection_set.selections.iter().collect();
                        collect_active_graphql_fields_rec(
                            schema,
                            doc,
                            parent_type,
                            &refs,
                            vars,
                            visited_frags,
                            out,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Collects active merged fields for `parent_type` from `selections`, honoring `@skip`/`@include`
/// directives, type conditions, inline fragments, and named fragment spreads (`GQL-002`).
pub fn collect_active_graphql_fields<'a>(
    schema: &apollo_compiler::Schema,
    doc: &'a apollo_compiler::executable::ExecutableDocument,
    parent_type: &str,
    selections: &[&'a Selection],
    vars: &Map<String, Value>,
) -> GapResult<Vec<CollectedGraphqlField<'a>>> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    collect_active_graphql_fields_rec(
        schema,
        doc,
        parent_type,
        selections,
        vars,
        &mut visited,
        &mut out,
    )?;
    Ok(out)
}

/// Projects a JSON value according to a GraphQL selection set, applying field filtering, aliases,
/// fragments, `__typename`, and nested `@skip`/`@include` directives (`GQL-002`, `FLOW-001`).
pub fn project_graphql_json_value(
    schema: &apollo_compiler::Schema,
    doc: &apollo_compiler::executable::ExecutableDocument,
    type_name: &str,
    selections: &[&Selection],
    val: &Value,
    vars: &Map<String, Value>,
) -> GapResult<Value> {
    if selections.is_empty() {
        return Ok(val.clone());
    }
    match val {
        Value::Null => Ok(Value::Null),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(project_graphql_json_value(
                    schema, doc, type_name, selections, item, vars,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let effective_type = match map.get("__typename").and_then(Value::as_str) {
                Some(rt)
                    if matches!(schema.types.get(rt), Some(ExtendedType::Object(_)))
                        && schema_type_matches(schema, type_name, rt) =>
                {
                    rt
                }
                _ => type_name,
            };
            let fields =
                collect_active_graphql_fields(schema, doc, effective_type, selections, vars)?;
            let mut out = Map::with_capacity(fields.len());
            for field in fields {
                if field.name == "__typename" {
                    out.insert(field.response_key, Value::String(effective_type.to_owned()));
                    continue;
                }
                let raw_child = map.get(&field.name);
                if field.child_selections.is_empty() {
                    out.insert(
                        field.response_key,
                        raw_child.cloned().unwrap_or(Value::Null),
                    );
                } else if let Some(child_val) = raw_child.filter(|v| !v.is_null()) {
                    let child_ty = lookup_schema_field(schema, effective_type, &field.name)
                        .map_or(effective_type, |fd| fd.ty.inner_named_type().as_str());
                    let projected = project_graphql_json_value(
                        schema,
                        doc,
                        child_ty,
                        &field.child_selections,
                        child_val,
                        vars,
                    )?;
                    out.insert(field.response_key, projected);
                } else {
                    out.insert(field.response_key, Value::Null);
                }
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Looks up the inner named return type of `parent_type.field_name` in `schema`.
#[must_use]
pub fn schema_field_inner_type<'a>(
    schema: &'a apollo_compiler::Schema,
    parent_type: &str,
    field_name: &str,
) -> Option<&'a str> {
    lookup_schema_field(schema, parent_type, field_name).map(|fd| fd.ty.inner_named_type().as_str())
}

/// Converts `serde_json::Value` to `gap_sec::authn::json::JsonValue` with depth guard (`REC-003`).
pub fn serde_to_gap_json(value: &Value, depth: usize) -> Result<JsonValue, GapError> {
    if depth > 64 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "JSON depth exceeded 64 during receipt canonicalization",
        ));
    }
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(JsonValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(JsonValue::Int(i))
                } else if u <= (1_u64 << 53) {
                    Ok(JsonValue::Float(u as f64))
                } else {
                    Ok(JsonValue::String(u.to_string()))
                }
            } else if let Some(f) = n.as_f64() {
                Ok(JsonValue::Float(f))
            } else {
                Err(GapError::new(
                    ErrorCode::ValidationError,
                    "invalid JSON number in receipt canonicalization",
                ))
            }
        }
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(serde_to_gap_json(item, depth + 1)?);
            }
            Ok(JsonValue::Array(out))
        }
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), serde_to_gap_json(v, depth + 1)?);
            }
            Ok(JsonValue::Object(out))
        }
    }
}
