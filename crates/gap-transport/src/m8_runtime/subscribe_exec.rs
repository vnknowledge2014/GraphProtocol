//! Transport adapter spawning hardened branch `Subscription` streams over `graphql-sse`
//! (`GQLX-009`, `GQLX-010`, `RUN-051`, `INV-12`, `SEC-050`, `ADR-037`).

use std::sync::Arc;

use apollo_compiler::Schema;
use apollo_compiler::executable::{OperationType, Selection};
use apollo_compiler::schema::ExtendedType;
use bytes::Bytes;
use gap_core::error::{ErrorCode, GapError, PathSegment};
use gap_exec::exec::GraphqlError;
use gap_exec::subscribe::{
    BranchSubscriptionItem, BranchSubscriptionSpec, SUBSCRIPTION_CHANNEL_CAPACITY,
    SubscriptionEventAuthorizer, branch_subscription_error_envelope,
    resolve_branch_subscription_owner, start_branch_subscription,
};
use gap_ngc_sdk::connector::CallScope;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_proto::ngc::v1::{Selection as ProtoSelection, SelectionField as ProtoSelectionField};
use serde_json::{Map, Value};
use tokio::sync::mpsc;
use tracing::Instrument as _;

use crate::app::AppState;
use crate::gateway::AdmissionGuard;
use crate::m8_runtime::{
    CedarSubscriptionAuthorizer, collect_active_graphql_fields, eval_ast_directives_included,
};
use crate::pipeline::ExecStageRequest;
use crate::sse::{SseStreamHandle, format_sse_complete, format_sse_next};

fn build_subscription_spec(req: &ExecStageRequest) -> Result<BranchSubscriptionSpec, GapError> {
    let op = req.validated.operation().ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            "missing validated Subscription operation",
        )
    })?;
    if op.operation_type != OperationType::Subscription {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "expected GraphQL Subscription operation",
        ));
    }

    let sub_root = req
        .snapshot
        .schema
        .schema_definition
        .subscription
        .as_ref()
        .map_or("Subscription", |n| n.as_str());
    let op_sels: Vec<&Selection> = op.selection_set.selections.iter().collect();
    let active_roots = collect_active_graphql_fields(
        &req.snapshot.schema,
        &req.validated.document,
        sub_root,
        &op_sels,
        &req.variables,
    )?;
    if active_roots.len() != 1 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "GraphQL Subscription operations must select exactly one root field",
        ));
    }
    let root_field = &active_roots[0];
    let branch_uid = resolve_branch_subscription_owner(&req.snapshot, sub_root, &root_field.name)
        .ok_or_else(|| {
        GapError::new(
            ErrorCode::UnsupportedFeature,
            "GraphQL subscriptions are only supported for branch-owned Subscription fields",
        )
    })?;

    let mut arg_map = Map::new();
    for arg in &root_field.field.arguments {
        if let Some(val) = super::surface::ast_value_to_json(&arg.value, &req.variables) {
            arg_map.insert(arg.name.as_str().to_owned(), val);
        }
    }
    let arguments = (!arg_map.is_empty()).then(|| json_map_to_prost_struct(&arg_map));

    let return_type =
        lookup_subscription_return_type(&req.snapshot.schema, sub_root, &root_field.name);
    let selection = build_proto_selection_tree(
        &req.snapshot.schema,
        &req.validated.document,
        return_type.as_deref(),
        &root_field.child_selections,
        &req.variables,
    );

    let has_pii_scope = super::standard_exec::principal_has_pii_read(&req.principal);
    let resume_token = req
        .variables
        .get("resumeToken")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    Ok(BranchSubscriptionSpec {
        branch_uid,
        operation: root_field.name.clone(),
        response_key: root_field.response_key.clone(),
        return_type,
        arguments,
        selection,
        has_pii_scope,
        resume_token,
        snapshot_generation: req.snapshot.generation,
        request_id: req.request_id.clone(),
    })
}

fn lookup_subscription_return_type(
    schema: &Schema,
    sub_root: &str,
    field_name: &str,
) -> Option<String> {
    let ExtendedType::Object(obj) = schema.types.get(sub_root)? else {
        return None;
    };
    obj.fields
        .get(field_name)
        .map(|fd| fd.ty.inner_named_type().as_str().to_owned())
}

fn build_proto_selection_tree(
    schema: &Schema,
    doc: &apollo_compiler::executable::ExecutableDocument,
    parent_type: Option<&str>,
    selections: &[&Selection],
    vars: &Map<String, Value>,
) -> Option<ProtoSelection> {
    let ty = parent_type?;
    let Ok(fields) = collect_active_graphql_fields(schema, doc, ty, selections, vars) else {
        return None;
    };
    if fields.is_empty() {
        return None;
    }
    let proto_fields: Vec<ProtoSelectionField> = fields
        .into_iter()
        .filter(|f| f.name != "__typename")
        .map(|f| {
            let child_ty = schema.types.get(ty).and_then(|ext| match ext {
                ExtendedType::Object(o) => o
                    .fields
                    .get(f.name.as_str())
                    .map(|fd| fd.ty.inner_named_type().as_str().to_owned()),
                ExtendedType::Interface(i) => i
                    .fields
                    .get(f.name.as_str())
                    .map(|fd| fd.ty.inner_named_type().as_str().to_owned()),
                _ => None,
            });
            let children = build_proto_selection_tree(
                schema,
                doc,
                child_ty.as_deref(),
                &f.child_selections,
                vars,
            );
            let mut arg_map = Map::new();
            for arg in &f.field.arguments {
                if let Some(val) = super::surface::ast_value_to_json(&arg.value, vars) {
                    arg_map.insert(arg.name.as_str().to_owned(), val);
                }
            }
            let _ = eval_ast_directives_included(&f.field.directives, vars);
            ProtoSelectionField {
                name: f.name.clone(),
                alias: if f.response_key != f.name {
                    f.response_key
                } else {
                    String::new()
                },
                args: (!arg_map.is_empty()).then(|| json_map_to_prost_struct(&arg_map)),
                children,
            }
        })
        .collect();
    (!proto_fields.is_empty()).then_some(ProtoSelection {
        fields: proto_fields,
    })
}

async fn emit_error_and_complete(
    tx: &mpsc::Sender<Bytes>,
    mut err: GraphqlError,
    request_id: &str,
    redactor: &gap_sec::vault::Redactor,
    cancel: &tokio_util::sync::CancellationToken,
) {
    err.message = redactor.redact_error_message(&err.message);
    let envelope = branch_subscription_error_envelope(err, request_id);
    if let Ok(bytes) = serde_json::to_vec(&envelope) {
        let frame = format_sse_next(&bytes);
        let _ = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(()),
            res = tx.send(frame) => res.map_err(|_| ()),
        };
    }
    let _ = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(()),
        res = tx.send(format_sse_complete()) => res.map_err(|_| ()),
    };
}

/// Spawns a hardened branch `Subscription` producer streaming `graphql-sse` frames through a
/// bounded `64`-capacity channel with per-event Cedar authorization and `INV-12` drop cancellation
/// (`GQLX-009`, `GQLX-010`, `RUN-051`, `INV-12`, `SEC-050`).
pub(crate) fn spawn_branch_subscription_sse(
    state: Arc<AppState>,
    req: ExecStageRequest,
) -> SseStreamHandle {
    let (tx, rx) = mpsc::channel::<Bytes>(SUBSCRIPTION_CHANNEL_CAPACITY);
    let stream_cancel = req.cancel.clone();
    let producer_cancel = req.cancel.clone();
    let producer_guard = state.metrics.track_sse_producer();
    let parent_span = tracing::Span::current();

    tokio::spawn(
        async move {
            let _guard = producer_guard;
            let spec = match build_subscription_spec(&req) {
                Ok(s) => s,
                Err(gap_err) => {
                    emit_error_and_complete(
                        &tx,
                        GraphqlError::new(gap_err.code(), gap_err.message()),
                        &req.request_id,
                        state.secret_redactor.as_ref(),
                        &producer_cancel,
                    )
                    .await;
                    return;
                }
            };

            let upstream_cancel = producer_cancel.child_token();
            let scope = CallScope {
                cancel: upstream_cancel.clone(),
                deadline: tokio::time::Instant::from_std(req.deadline.into_std()),
                request_id: req.request_id.clone(),
                tenant_id: req.principal.tenant.as_str().to_owned(),
                traceparent: String::new(),
                metadata: std::collections::BTreeMap::new(),
            };

            let authorizer: Arc<dyn SubscriptionEventAuthorizer> =
                Arc::new(CedarSubscriptionAuthorizer::new(
                    state.policy_store.clone(),
                    req.policy.clone(),
                    state.config.profile,
                    req.principal.clone(),
                    Arc::clone(&req.snapshot),
                    req.validated.clone(),
                    req.variables.clone(),
                    req.authz_context.clone(),
                    req.request_id.clone(),
                ));

            let current_registry = state.current_registry();
            let mut handle = match start_branch_subscription(
                &current_registry,
                Arc::clone(&req.snapshot),
                spec.clone(),
                scope,
                authorizer,
                Arc::clone(&state.secret_redactor),
            )
            .await
            {
                Ok(h) => h,
                Err(gap_err) => {
                    emit_error_and_complete(
                        &tx,
                        GraphqlError::new(gap_err.code(), gap_err.message())
                            .with_path(vec![PathSegment::Field(spec.response_key.clone())]),
                        &req.request_id,
                        state.secret_redactor.as_ref(),
                        &producer_cancel,
                    )
                    .await;
                    return;
                }
            };

            loop {
                let next_item = tokio::select! {
                    biased;
                    () = producer_cancel.cancelled() => return,
                    item = handle.recv() => item,
                };
                match next_item {
                    Some(BranchSubscriptionItem::Next(envelope)) => {
                        if let Ok(json_bytes) = serde_json::to_vec(&envelope) {
                            let frame = format_sse_next(&json_bytes);
                            let sent = tokio::select! {
                                biased;
                                () = producer_cancel.cancelled() => false,
                                res = tx.send(frame) => res.is_ok(),
                            };
                            if !sent {
                                upstream_cancel.cancel();
                                producer_cancel.cancel();
                                return;
                            }
                        }
                    }
                    Some(BranchSubscriptionItem::Error(err)) => {
                        emit_error_and_complete(
                            &tx,
                            err,
                            &req.request_id,
                            state.secret_redactor.as_ref(),
                            &producer_cancel,
                        )
                        .await;
                        upstream_cancel.cancel();
                        return;
                    }
                    None => {
                        let _ = tokio::select! {
                            biased;
                            () = producer_cancel.cancelled() => Err(()),
                            res = tx.send(format_sse_complete()) => res.map_err(|_| ()),
                        };
                        return;
                    }
                }
            }
        }
        .instrument(parent_span),
    );

    SseStreamHandle {
        rx,
        cancel: stream_cancel,
        admission: AdmissionGuard::none(),
    }
}
