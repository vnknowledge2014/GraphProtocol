//! Hardened branch `Subscription` streaming (`GQLX-009`, `GQLX-010`, `RUN-051`, `INV-12`, `SEC-050`, `ADR-037`).
//!
//! Routes GraphQL `Subscription` root selections targeting branch-owned `OpKind::Subscription`
//! operations through [`ConnectorRegistry::open_subscribe`], enforcing per-event Cedar authorization
//! (`Discover` + `Execute`), `@pii` field masking, secret scrubbing, `<gap:untrusted>` taint
//! tagging, a bounded `64`-capacity backpressure channel, and `INV-12` drop cancellation.

use std::sync::Arc;

use apollo_compiler::Schema;
use apollo_compiler::schema::ExtendedType;
use futures_util::StreamExt as _;
use gap_core::error::{ErrorCode, GapError, PathSegment};
use gap_core::ids::BranchUid;
use gap_core::snapshot::Snapshot;
use gap_ngc_sdk::connector::CallScope;
use gap_ngc_sdk::error::prost_struct_to_json_map;
use gap_proto::ngc::v1::{Selection, SubscribeRequest};
use gap_sec::vault::Redactor;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::connector_layer::{BranchQueryError, ConnectorRegistry};
use crate::exec::error::{GraphqlError, map_ngc_error_with_redactor};

/// Fixed bounded channel capacity for branch subscriptions (`RUN-051`, `GQLX-010`).
pub const SUBSCRIPTION_CHANNEL_CAPACITY: usize = 64;

/// Mandatory taint marker attached to every branch-originating subscription event (`GQLX-009`, `TM-02`).
pub const UNTRUSTED_TAINT_TAG: &str = "<gap:untrusted>";

/// Per-event authorization hook evaluated BEFORE forwarding each subscription event (`GQLX-009`).
///
/// Implementations must check both `Discover` and `Execute` permissions against the current
/// policy store so mid-stream policy revocations terminate delivery immediately.
pub trait SubscriptionEventAuthorizer: Send + Sync {
    /// Returns `Ok(())` to allow emitting the event or `Err(GapError)` to fail closed and cancel
    /// the upstream connector stream.
    fn authorize_event(&self) -> Result<(), GapError>;
}

/// Permissive dev-mode authorizer when no Cedar policy store is active.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllEventAuthorizer;

impl SubscriptionEventAuthorizer for AllowAllEventAuthorizer {
    fn authorize_event(&self) -> Result<(), GapError> {
        Ok(())
    }
}

/// Validated specification of a branch-owned root `Subscription` operation (`GQLX-009`).
#[derive(Debug, Clone)]
pub struct BranchSubscriptionSpec {
    /// Owning branch UID in the pinned snapshot.
    pub branch_uid: BranchUid,
    /// Upstream NGC operation name (`Subscription.<field>` local name).
    pub operation: String,
    /// GraphQL response key (alias or field name) under `data`.
    pub response_key: String,
    /// Schema return named type of the subscription field (for recursive `@pii` inspection).
    pub return_type: Option<String>,
    /// Coerced field arguments converted to protobuf `Struct`.
    pub arguments: Option<prost_types::Struct>,
    /// Projected child selection tree forwarded to the branch connector.
    pub selection: Option<Selection>,
    /// Whether the caller holds validated `pii:read` scope (across all delegators if delegated).
    pub has_pii_scope: bool,
    /// Optional resume token forwarded on subscribe reconnects.
    pub resume_token: String,
    /// Pinned snapshot generation number for `extensions.gap.generation`.
    pub snapshot_generation: u64,
    /// Request correlation ID.
    pub request_id: String,
}

/// Items emitted on [`BranchSubscriptionHandle`] bounded channel (`RUN-051`, `GQLX-009`, `GQLX-010`).
#[derive(Debug, Clone)]
pub enum BranchSubscriptionItem {
    /// Validated GraphQL event envelope `{ "data": { "<key>": ... }, "extensions": { ... } }`.
    Next(Value),
    /// Sanitized GraphQL error envelope triggering immediate stream termination (`GAP_FORBIDDEN`, etc.).
    Error(GraphqlError),
}

struct ArmedCancel {
    token: CancellationToken,
    armed: bool,
}

impl ArmedCancel {
    fn disarm(mut self) -> CancellationToken {
        self.armed = false;
        self.token.clone()
    }
}

impl Drop for ArmedCancel {
    fn drop(&mut self) {
        if self.armed {
            self.token.cancel();
        }
    }
}

/// Handle to a running bounded branch subscription stream (`INV-12` cancel-on-drop).
///
/// Dropping this handle cancels the upstream connector subscription immediately. Call
/// [`Self::into_parts`] to transfer cancellation ownership to an HTTP `SseBodyStream` `DropGuard`.
pub struct BranchSubscriptionHandle {
    rx: mpsc::Receiver<BranchSubscriptionItem>,
    cancel_guard: ArmedCancel,
}

impl BranchSubscriptionHandle {
    /// Receives the next authorized, masked, and tainted event item, or `None` on stream end.
    pub async fn recv(&mut self) -> Option<BranchSubscriptionItem> {
        self.rx.recv().await
    }

    /// Cancels the subscription explicitly.
    pub fn cancel(&self) {
        self.cancel_guard.token.cancel();
    }

    /// Transfers receiver and [`CancellationToken`] to another `DropGuard` owner (such as HTTP SSE)
    /// without firing cancellation prematurely during move.
    #[must_use]
    pub fn into_parts(self) -> (mpsc::Receiver<BranchSubscriptionItem>, CancellationToken) {
        let cancel = self.cancel_guard.disarm();
        (self.rx, cancel)
    }
}

/// Starts a hardened branch `Subscription` forwarder backed by [`ConnectorRegistry::open_subscribe`]
/// (`GQLX-009`, `GQLX-010`, `RUN-051`, `INV-12`, `SEC-050`).
///
/// # Errors
///
/// Returns [`GapError`] if initial authorization or opening the upstream connector stream fails.
pub async fn start_branch_subscription(
    registry: &ConnectorRegistry,
    snapshot: Arc<Snapshot>,
    spec: BranchSubscriptionSpec,
    scope: CallScope,
    authorizer: Arc<dyn SubscriptionEventAuthorizer>,
    redactor: Arc<Redactor>,
) -> Result<BranchSubscriptionHandle, GapError> {
    authorizer.authorize_event()?;

    let sub_req = SubscribeRequest {
        ctx: None,
        operation: spec.operation.clone(),
        arguments: spec.arguments.clone(),
        selection: spec.selection.clone(),
        resume_token: spec.resume_token.clone(),
    };

    let upstream = registry
        .open_subscribe(&spec.branch_uid, sub_req, scope.clone())
        .await
        .map_err(|err| match err {
            BranchQueryError::Registry(e) => e,
            BranchQueryError::Connector(ngc_err) => {
                let mapped = map_ngc_error_with_redactor(
                    &ngc_err,
                    Some(vec![PathSegment::Field(spec.response_key.clone())]),
                    &[],
                    Some(redactor.as_ref()),
                );
                GapError::new(mapped.extensions.code, mapped.message)
            }
        })?;

    let cancel = scope.cancel.clone();
    let pump_cancel = cancel.clone();
    let (tx, rx) = mpsc::channel::<BranchSubscriptionItem>(SUBSCRIPTION_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        let mut upstream = upstream;
        loop {
            let next_res = tokio::select! {
                biased;
                () = pump_cancel.cancelled() => break,
                item = upstream.next() => item,
            };

            let Some(item) = next_res else {
                break;
            };

            match item {
                Ok(event) => {
                    if let Err(authz_err) = authorizer.authorize_event() {
                        let gql_err = GraphqlError::new(authz_err.code(), authz_err.message())
                            .with_path(vec![PathSegment::Field(spec.response_key.clone())]);
                        let _ = tokio::select! {
                            biased;
                            () = pump_cancel.cancelled() => Err(()),
                            res = tx.send(BranchSubscriptionItem::Error(gql_err)) => res.map_err(|_| ()),
                        };
                        pump_cancel.cancel();
                        break;
                    }

                    let payload_val = event
                        .payload
                        .as_ref()
                        .map_or(Value::Object(Map::new()), |st| {
                            Value::Object(prost_struct_to_json_map(st))
                        });
                    let scrubbed = scrub_event_json(
                        payload_val,
                        &snapshot.schema,
                        spec.return_type.as_deref(),
                        spec.selection.as_ref(),
                        spec.has_pii_scope,
                        &redactor,
                        0,
                    );

                    let mut data = Map::new();
                    data.insert(spec.response_key.clone(), scrubbed);

                    let mut gap_ext = Map::new();
                    gap_ext.insert(
                        "generation".to_owned(),
                        Value::Number(serde_json::Number::from(spec.snapshot_generation)),
                    );
                    gap_ext.insert(
                        "taint".to_owned(),
                        json!({
                            "untrustedInput": true,
                            "tag": UNTRUSTED_TAINT_TAG,
                        }),
                    );
                    if !event.id.is_empty() {
                        gap_ext.insert(
                            "eventId".to_owned(),
                            Value::String(redactor.redact_error_message(&event.id)),
                        );
                    }
                    if !event.resume_token.is_empty() {
                        gap_ext.insert(
                            "resumeToken".to_owned(),
                            Value::String(redactor.redact_error_message(&event.resume_token)),
                        );
                    }

                    let mut extensions = Map::new();
                    extensions.insert("gap".to_owned(), Value::Object(gap_ext));

                    let mut data_val = Value::Object(data);
                    redactor.redact_json_registered_secrets(&mut data_val);

                    let envelope = json!({
                        "data": data_val,
                        "extensions": Value::Object(extensions),
                    });

                    let send_ok = tokio::select! {
                        biased;
                        () = pump_cancel.cancelled() => false,
                        res = tx.send(BranchSubscriptionItem::Next(envelope)) => res.is_ok(),
                    };
                    if !send_ok {
                        pump_cancel.cancel();
                        break;
                    }
                }
                Err(ngc_err) => {
                    let mapped = map_ngc_error_with_redactor(
                        &ngc_err,
                        Some(vec![PathSegment::Field(spec.response_key.clone())]),
                        &[],
                        Some(redactor.as_ref()),
                    );
                    let _ = tokio::select! {
                        biased;
                        () = pump_cancel.cancelled() => Err(()),
                        res = tx.send(BranchSubscriptionItem::Error(mapped)) => res.map_err(|_| ()),
                    };
                    pump_cancel.cancel();
                    break;
                }
            }
        }
    });

    Ok(BranchSubscriptionHandle {
        rx,
        cancel_guard: ArmedCancel {
            token: cancel,
            armed: true,
        },
    })
}

/// Validates that `snapshot` owns an `OpKind::Subscription` root field for `field_name` (`GQLX-009`).
#[must_use]
pub fn resolve_branch_subscription_owner(
    snapshot: &Snapshot,
    sub_root_type: &str,
    field_name: &str,
) -> Option<BranchUid> {
    if field_name.starts_with("gap") || field_name.starts_with("__") {
        return None;
    }
    let owner = snapshot
        .ownership
        .owner(&gap_core::snapshot::FieldCoordinate::new(
            sub_root_type,
            field_name,
        ))?;
    let branch = snapshot.branches.get(&owner)?;
    let has_sub_op = branch.operations.iter().any(|op| {
        let op_local = op.id.as_str().rsplit('.').next().unwrap_or(op.id.as_str());
        op.kind == gap_core::snapshot::OpKind::Subscription && op_local == field_name
    });
    has_sub_op.then_some(owner)
}

fn scrub_event_json(
    value: Value,
    schema: &Schema,
    type_name: Option<&str>,
    selection: Option<&Selection>,
    has_pii_scope: bool,
    redactor: &Redactor,
    depth: usize,
) -> Value {
    if depth > 32 {
        return Value::Null;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value,
        Value::String(s) => Value::String(redactor.redact_text(&s)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| {
                    scrub_event_json(
                        item,
                        schema,
                        type_name,
                        selection,
                        has_pii_scope,
                        redactor,
                        depth + 1,
                    )
                })
                .collect(),
        ),
        Value::Object(mut map) => {
            let effective_type = resolve_runtime_object_type(schema, type_name, &map);
            if let Some(sel) = selection.filter(|s| !s.fields.is_empty()) {
                let mut out = Map::with_capacity(sel.fields.len() + 1);
                if let Some(tn) = map.remove("__typename") {
                    let scrubbed_tn = match tn {
                        Value::String(s) => Value::String(redactor.redact_text(&s)),
                        other => other,
                    };
                    out.insert("__typename".to_owned(), scrubbed_tn);
                }
                for sf in &sel.fields {
                    if sf.name == "__typename" {
                        continue;
                    }
                    let response_key = if sf.alias.is_empty() {
                        sf.name.as_str()
                    } else {
                        sf.alias.as_str()
                    };
                    let child_val_opt = map.get(response_key).cloned().or_else(|| {
                        if !sf.alias.is_empty() {
                            map.get(sf.name.as_str()).cloned()
                        } else {
                            None
                        }
                    });
                    let Some(child_val) = child_val_opt else {
                        continue;
                    };
                    // Check `@pii` and nested return types against the canonical schema field name
                    // (`sf.name`), NEVER the caller's response alias (`GQLX-009`, `SEC-111`, `INV-04`).
                    if !has_pii_scope
                        && schema_field_has_pii(schema, effective_type.as_deref(), &sf.name)
                    {
                        out.insert(response_key.to_owned(), Value::String("***".to_owned()));
                        continue;
                    }
                    let child_ty = effective_type
                        .as_deref()
                        .and_then(|ty| lookup_child_named_type(schema, ty, &sf.name));
                    let scrubbed_child = scrub_event_json(
                        child_val,
                        schema,
                        child_ty.as_deref(),
                        sf.children.as_ref(),
                        has_pii_scope,
                        redactor,
                        depth + 1,
                    );
                    out.insert(response_key.to_owned(), scrubbed_child);
                }
                return Value::Object(out);
            }

            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                if k == "__typename" {
                    continue;
                }
                if !has_pii_scope && schema_field_has_pii(schema, effective_type.as_deref(), &k) {
                    map.insert(k, Value::String("***".to_owned()));
                    continue;
                }
                let child_ty = effective_type
                    .as_deref()
                    .and_then(|ty| lookup_child_named_type(schema, ty, &k));
                if let Some(child_val) = map.remove(&k) {
                    let scrubbed_child = scrub_event_json(
                        child_val,
                        schema,
                        child_ty.as_deref(),
                        None,
                        has_pii_scope,
                        redactor,
                        depth + 1,
                    );
                    map.insert(k, scrubbed_child);
                }
            }
            Value::Object(map)
        }
    }
}

fn resolve_runtime_object_type(
    schema: &Schema,
    declared: Option<&str>,
    obj: &Map<String, Value>,
) -> Option<String> {
    if let Some(raw_tn) = obj.get("__typename").and_then(Value::as_str)
        && matches!(schema.types.get(raw_tn), Some(ExtendedType::Object(_)))
    {
        return Some(raw_tn.to_owned());
    }
    declared.map(str::to_owned)
}

fn schema_field_has_pii(schema: &Schema, type_name: Option<&str>, field_name: &str) -> bool {
    let Some(ty) = type_name else {
        return false;
    };
    match schema.types.get(ty) {
        Some(ExtendedType::Object(obj)) => obj
            .fields
            .get(field_name)
            .is_some_and(|fd| fd.directives.has("pii")),
        Some(ExtendedType::Interface(iface)) => iface
            .fields
            .get(field_name)
            .is_some_and(|fd| fd.directives.has("pii")),
        Some(ExtendedType::Union(u)) => u.members.iter().any(|m| {
            schema
                .types
                .get(m.name.as_str())
                .is_some_and(|ext| match ext {
                    ExtendedType::Object(o) => o
                        .fields
                        .get(field_name)
                        .is_some_and(|fd| fd.directives.has("pii")),
                    _ => false,
                })
        }),
        _ => false,
    }
}

fn lookup_child_named_type(schema: &Schema, parent_type: &str, field_name: &str) -> Option<String> {
    match schema.types.get(parent_type) {
        Some(ExtendedType::Object(obj)) => obj
            .fields
            .get(field_name)
            .map(|fd| fd.ty.inner_named_type().as_str().to_owned()),
        Some(ExtendedType::Interface(iface)) => iface
            .fields
            .get(field_name)
            .map(|fd| fd.ty.inner_named_type().as_str().to_owned()),
        _ => None,
    }
}

/// Converts a single `BranchSubscriptionError` into an HTTP-safe internal error when pre-flight fails.
#[must_use]
pub fn branch_subscription_error_envelope(err: GraphqlError, request_id: &str) -> Value {
    let mut ext = json!({
        "code": err.extensions.code.as_str(),
        "requestId": request_id,
    });
    if let (Some(obj), Some(retry)) = (ext.as_object_mut(), err.extensions.retry) {
        obj.insert(
            "retry".to_owned(),
            serde_json::to_value(retry).unwrap_or(Value::Null),
        );
    }
    json!({
        "errors": [
            {
                "message": err.message,
                "path": err.path,
                "extensions": ext,
            }
        ],
        "data": Value::Null,
    })
}

/// Builds a `GapError` for invalid/multi-root subscription selections.
#[must_use]
pub fn subscription_validation_error(msg: impl Into<String>) -> GapError {
    GapError::new(ErrorCode::ValidationError, msg)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use gap_proto::ngc::v1::{Selection, SelectionField};
    use gap_sec::vault::{Redactor, SecretString};
    use serde_json::json;

    use super::scrub_event_json;

    // spec: GQLX-009, GQLX-010, INV-04, SEC-111
    #[test]
    fn scrub_event_json_masks_aliased_pii_fields_and_strips_undeclared_keys() {
        let sdl = r#"
            directive @pii on FIELD_DEFINITION
            type Profile {
                ssn: String @pii
                city: String
            }
            type UserEvent {
                email: String @pii
                profile: Profile
                note: String
            }
            type Query { ping: Boolean }
        "#;
        let schema = apollo_compiler::Schema::parse(sdl, "test.graphql")
            .unwrap()
            .validate()
            .unwrap();
        let redactor = Redactor::new();
        redactor.register_secret(&SecretString::new("CANARY_SUB_SECRET".to_owned()));

        let selection = Selection {
            fields: vec![
                SelectionField {
                    name: "email".to_owned(),
                    alias: "x".to_owned(),
                    args: None,
                    children: None,
                },
                SelectionField {
                    name: "profile".to_owned(),
                    alias: "p".to_owned(),
                    args: None,
                    children: Some(Selection {
                        fields: vec![
                            SelectionField {
                                name: "ssn".to_owned(),
                                alias: "s".to_owned(),
                                args: None,
                                children: None,
                            },
                            SelectionField {
                                name: "city".to_owned(),
                                alias: String::new(),
                                args: None,
                                children: None,
                            },
                        ],
                    }),
                },
                SelectionField {
                    name: "note".to_owned(),
                    alias: String::new(),
                    args: None,
                    children: None,
                },
            ],
        };

        let raw_payload = json!({
            "x": "alice@secret.test",
            "p": {
                "s": "123-45-6789",
                "city": "Hanoi",
                "undeclaredNested": "leaked-extra"
            },
            "note": "hello CANARY_SUB_SECRET",
            "undeclaredTop": "should-not-escape"
        });

        let masked = scrub_event_json(
            raw_payload.clone(),
            &schema,
            Some("UserEvent"),
            Some(&selection),
            false,
            &redactor,
            0,
        );
        assert_eq!(
            masked,
            json!({
                "x": "***",
                "p": {
                    "s": "***",
                    "city": "Hanoi"
                },
                "note": "hello ***"
            })
        );

        // When caller holds validated pii:read scope, values pass through (still secret-scrubbed and selection-projected).
        let unmasked = scrub_event_json(
            raw_payload,
            &schema,
            Some("UserEvent"),
            Some(&selection),
            true,
            &redactor,
            0,
        );
        assert_eq!(
            unmasked,
            json!({
                "x": "alice@secret.test",
                "p": {
                    "s": "123-45-6789",
                    "city": "Hanoi"
                },
                "note": "hello ***"
            })
        );
    }
}
