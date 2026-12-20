//! Hardened branch `Subscription` streaming (`GQLX-009`, `GQLX-010`, `RUN-051`, `RUN-104`, `INV-12`, `SEC-050`, `SEC-083`, `ADR-037`, `ADR-051`).
//!
//! Routes GraphQL `Subscription` root selections targeting branch-owned `OpKind::Subscription`
//! operations through [`ConnectorRegistry::open_subscribe`] and [`DisruptorSubscriptionHub`],
//! enforcing per-event Cedar authorization (`Discover` + `Execute`), `@pii` field masking, secret
//! scrubbing, `<gap:untrusted>` taint tagging, bounded backpressure / SPMC lag isolation, and
//! `INV-12` drop cancellation.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use apollo_compiler::Schema;
use apollo_compiler::schema::ExtendedType;
use futures_util::StreamExt as _;
use gap_core::error::{ErrorCode, GapError, PathSegment};
use gap_core::ids::BranchUid;
use gap_core::ring::{RecvError, RingConfigError, SpmcBroadcastRing, SpmcSubscriber};
use gap_core::snapshot::Snapshot;
use gap_ngc_sdk::connector::CallScope;
use gap_ngc_sdk::error::prost_struct_to_json_map;
use gap_proto::ngc::v1::{Selection, SubscribeRequest};
use gap_sec::vault::Redactor;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, mpsc};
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
                    let envelope = build_subscription_envelope(
                        &snapshot.schema,
                        &spec,
                        spec.has_pii_scope,
                        &redactor,
                        payload_val,
                        &event.id,
                        &event.resume_token,
                    );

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

fn build_subscription_envelope(
    schema: &Schema,
    spec: &BranchSubscriptionSpec,
    has_pii_scope: bool,
    redactor: &Redactor,
    raw_payload: Value,
    event_id: &str,
    resume_token: &str,
) -> Value {
    let scrubbed = scrub_event_json(
        raw_payload,
        schema,
        spec.return_type.as_deref(),
        spec.selection.as_ref(),
        has_pii_scope,
        redactor,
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
    if !event_id.is_empty() {
        gap_ext.insert(
            "eventId".to_owned(),
            Value::String(redactor.redact_error_message(event_id)),
        );
    }
    if !resume_token.is_empty() {
        gap_ext.insert(
            "resumeToken".to_owned(),
            Value::String(redactor.redact_error_message(resume_token)),
        );
    }

    let mut extensions = Map::new();
    extensions.insert("gap".to_owned(), Value::Object(gap_ext));

    let mut data_val = Value::Object(data);
    redactor.redact_json_registered_secrets(&mut data_val);

    json!({
        "data": data_val,
        "extensions": Value::Object(extensions),
    })
}

#[derive(Debug, Clone)]
enum HubRingItem {
    Event {
        raw_payload: Value,
        event_id: String,
        resume_token: String,
    },
    Error(GraphqlError),
}

/// Lock-free SPMC broadcast subscription hub backed by [`SpmcBroadcastRing`] (`RUN-104`, `INV-02`, `INV-12`).
///
/// Slow subscribers never block the publisher or faster subscribers; each [`DisruptorSubscriber`]
/// maintains an independent sequence cursor, enforces its own per-event Cedar authorization and
/// `@pii` scope masking, attaches `<gap:untrusted>` taint metadata, and cancels cleanly on drop.
pub struct DisruptorSubscriptionHub {
    ring: Arc<SpmcBroadcastRing<HubRingItem>>,
    snapshot: Arc<Snapshot>,
    spec: BranchSubscriptionSpec,
    redactor: Arc<Redactor>,
    active_subscribers: Arc<AtomicUsize>,
    hub_cancel: CancellationToken,
    async_notify: Arc<Notify>,
}

impl fmt::Debug for DisruptorSubscriptionHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisruptorSubscriptionHub")
            .field("capacity", &self.ring.capacity())
            .field("published_count", &self.ring.published_count())
            .field(
                "active_subscribers",
                &self.active_subscribers.load(Ordering::Relaxed),
            )
            .field("is_closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Drop for DisruptorSubscriptionHub {
    fn drop(&mut self) {
        self.close();
    }
}

impl DisruptorSubscriptionHub {
    /// Creates a new [`DisruptorSubscriptionHub`] with power-of-two `capacity >= 2` (`RUN-100`, `RUN-104`).
    ///
    /// # Errors
    ///
    /// Returns [`RingConfigError`] when `capacity < 2` or `!capacity.is_power_of_two()`.
    pub fn with_capacity(
        capacity: usize,
        snapshot: Arc<Snapshot>,
        spec: BranchSubscriptionSpec,
        redactor: Arc<Redactor>,
    ) -> Result<Self, RingConfigError> {
        let ring = Arc::new(SpmcBroadcastRing::with_capacity(capacity)?);
        Ok(Self {
            ring,
            snapshot,
            spec,
            redactor,
            active_subscribers: Arc::new(AtomicUsize::new(0)),
            hub_cancel: CancellationToken::new(),
            async_notify: Arc::new(Notify::new()),
        })
    }

    /// Fixed ring capacity (always a power of two `>= 2`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.ring.capacity()
    }

    /// Total number of items published into the SPMC ring.
    #[must_use]
    pub fn published_count(&self) -> u64 {
        self.ring.published_count()
    }

    /// Number of currently live [`DisruptorSubscriber`] instances attached to this hub.
    #[must_use]
    pub fn active_subscribers(&self) -> usize {
        self.active_subscribers.load(Ordering::Acquire)
    }

    /// Returns `true` if [`Self::close`] has been called or the hub is cancelled.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.ring.is_closed() || self.hub_cancel.is_cancelled()
    }

    /// Returns a clone of the hub's [`CancellationToken`].
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.hub_cancel.clone()
    }

    /// Closes the SPMC broadcast ring, cancels all subscribers, and wakes async readers (`INV-12`).
    pub fn close(&self) {
        self.hub_cancel.cancel();
        self.ring.close();
        self.async_notify.notify_waiters();
    }

    /// Publishes a raw JSON event payload to all subscribers without locking (`RUN-104`, `INV-02`).
    ///
    /// Per-subscriber Cedar authorization, `@pii` masking, secret redaction, and `<gap:untrusted>`
    /// taint tagging are applied independently on each subscriber's cursor path.
    pub fn publish_payload(&self, raw_payload: Value) -> u64 {
        self.publish_event(raw_payload, String::new(), String::new())
    }

    /// Publishes a raw JSON event payload together with `event_id` and `resume_token` (`RUN-104`).
    pub fn publish_event(
        &self,
        raw_payload: Value,
        event_id: impl Into<String>,
        resume_token: impl Into<String>,
    ) -> u64 {
        let seq = self.ring.publish(Arc::new(HubRingItem::Event {
            raw_payload,
            event_id: event_id.into(),
            resume_token: resume_token.into(),
        }));
        self.async_notify.notify_waiters();
        seq
    }

    /// Publishes a connector [`gap_proto::ngc::v1::Event`] directly onto the SPMC ring (`RUN-104`).
    pub fn publish_ngc_event(&self, event: &gap_proto::ngc::v1::Event) -> u64 {
        let payload_val = event
            .payload
            .as_ref()
            .map_or(Value::Object(Map::new()), |st| {
                Value::Object(prost_struct_to_json_map(st))
            });
        self.publish_event(payload_val, &event.id, &event.resume_token)
    }

    /// Publishes a sanitized [`GraphqlError`] into the SPMC ring, terminating active readers cleanly.
    pub fn publish_error(&self, error: GraphqlError) -> u64 {
        let seq = self.ring.publish(Arc::new(HubRingItem::Error(error)));
        self.async_notify.notify_waiters();
        seq
    }

    /// Attaches a new independent [`DisruptorSubscriber`] at the current ring tail (`RUN-104`, `INV-04`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if the hub is already closed or initial authorization fails.
    pub fn subscribe(
        &self,
        authorizer: Arc<dyn SubscriptionEventAuthorizer>,
        has_pii_scope: bool,
    ) -> Result<DisruptorSubscriber, GapError> {
        if self.is_closed() {
            return Err(GapError::new(
                ErrorCode::Cancelled,
                "subscription hub is closed",
            ));
        }
        authorizer.authorize_event()?;

        let sub = self.ring.subscribe();
        self.active_subscribers.fetch_add(1, Ordering::AcqRel);
        let sub_cancel = self.hub_cancel.child_token();

        Ok(DisruptorSubscriber {
            ring: Arc::clone(&self.ring),
            sub,
            snapshot: Arc::clone(&self.snapshot),
            spec: self.spec.clone(),
            redactor: Arc::clone(&self.redactor),
            authorizer,
            has_pii_scope,
            active_subscribers: Arc::clone(&self.active_subscribers),
            sub_cancel,
            async_notify: Arc::clone(&self.async_notify),
            pending: VecDeque::new(),
            terminated: false,
        })
    }
}

/// Independent lock-free subscriber cursor on [`DisruptorSubscriptionHub`] (`RUN-104`, `INV-12`).
///
/// Dropping this subscriber cancels its child [`CancellationToken`] and decrements the hub's
/// active subscriber counter without impacting sibling subscribers.
pub struct DisruptorSubscriber {
    ring: Arc<SpmcBroadcastRing<HubRingItem>>,
    sub: SpmcSubscriber<HubRingItem>,
    snapshot: Arc<Snapshot>,
    spec: BranchSubscriptionSpec,
    redactor: Arc<Redactor>,
    authorizer: Arc<dyn SubscriptionEventAuthorizer>,
    has_pii_scope: bool,
    active_subscribers: Arc<AtomicUsize>,
    sub_cancel: CancellationToken,
    async_notify: Arc<Notify>,
    pending: VecDeque<BranchSubscriptionItem>,
    terminated: bool,
}

impl fmt::Debug for DisruptorSubscriber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisruptorSubscriber")
            .field("cursor", &self.sub.cursor())
            .field("has_pii_scope", &self.has_pii_scope)
            .field("terminated", &self.terminated)
            .field("cancelled", &self.sub_cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Drop for DisruptorSubscriber {
    fn drop(&mut self) {
        self.terminated = true;
        self.sub_cancel.cancel();
        self.active_subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl DisruptorSubscriber {
    /// Returns this subscriber's current lock-free ring read cursor (`RUN-104`).
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.sub.cursor()
    }

    /// Returns `true` if this subscriber has been cancelled or terminated.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.terminated || self.sub_cancel.is_cancelled()
    }

    /// Returns a clone of this subscriber's [`CancellationToken`] (`INV-12`).
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.sub_cancel.clone()
    }

    /// Explicitly cancels this subscriber without affecting sibling subscribers (`INV-12`).
    pub fn cancel(&mut self) {
        self.terminated = true;
        self.sub_cancel.cancel();
    }

    /// Non-blocking LMAX Smart Batching receive up to `max` items (`RUN-102`, `RUN-104`).
    ///
    /// Evaluates per-event Cedar authorization, `@pii` masking, secret scrubbing, and
    /// `<gap:untrusted>` taint tagging independently for this subscriber. On ring lag, surfaces
    /// [`ErrorCode::Overloaded`] while advancing to the live window; on authorization revocation,
    /// emits the authorization error and terminates only this subscriber.
    pub fn try_recv_batch(&mut self, max: usize) -> Vec<BranchSubscriptionItem> {
        if max == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max.min(SUBSCRIPTION_CHANNEL_CAPACITY));
        while out.len() < max {
            let Some(item) = self.pending.pop_front() else {
                break;
            };
            out.push(item);
        }
        if out.len() >= max || self.terminated {
            return out;
        }
        if self.sub_cancel.is_cancelled() {
            self.terminated = true;
            return out;
        }

        while out.len() < max && !self.terminated {
            let remaining = max.saturating_sub(out.len());
            let mut raw_buf = Vec::with_capacity(remaining);
            match self.sub.try_recv_batch(&mut raw_buf, remaining) {
                Ok(0) => break,
                Ok(_) => {
                    for item in raw_buf {
                        if self.sub_cancel.is_cancelled() {
                            self.terminated = true;
                            break;
                        }
                        match item.as_ref() {
                            HubRingItem::Event {
                                raw_payload,
                                event_id,
                                resume_token,
                            } => {
                                if let Err(authz_err) = self.authorizer.authorize_event() {
                                    let gql_err =
                                        GraphqlError::new(authz_err.code(), authz_err.message())
                                            .with_path(vec![PathSegment::Field(
                                                self.spec.response_key.clone(),
                                            )]);
                                    out.push(BranchSubscriptionItem::Error(gql_err));
                                    self.terminated = true;
                                    self.sub_cancel.cancel();
                                    break;
                                }
                                let envelope = build_subscription_envelope(
                                    &self.snapshot.schema,
                                    &self.spec,
                                    self.has_pii_scope,
                                    &self.redactor,
                                    raw_payload.clone(),
                                    event_id,
                                    resume_token,
                                );
                                out.push(BranchSubscriptionItem::Next(envelope));
                            }
                            HubRingItem::Error(err) => {
                                out.push(BranchSubscriptionItem::Error(err.clone()));
                                self.terminated = true;
                                self.sub_cancel.cancel();
                                break;
                            }
                        }
                    }
                }
                Err(RecvError::Lagged { missed }) => {
                    if let Err(authz_err) = self.authorizer.authorize_event() {
                        let gql_err = GraphqlError::new(authz_err.code(), authz_err.message())
                            .with_path(vec![PathSegment::Field(self.spec.response_key.clone())]);
                        out.push(BranchSubscriptionItem::Error(gql_err));
                        self.terminated = true;
                        self.sub_cancel.cancel();
                        break;
                    }
                    let lag_err = GraphqlError::new(
                        ErrorCode::Overloaded,
                        format!("subscription consumer lagged by {missed} events"),
                    )
                    .with_path(vec![PathSegment::Field(self.spec.response_key.clone())]);
                    out.push(BranchSubscriptionItem::Error(lag_err));
                    break;
                }
                Err(RecvError::Closed) => {
                    self.terminated = true;
                    break;
                }
            }
        }
        out
    }

    /// Asynchronously receives the next authorized, masked, and tainted item, or `None` when closed/cancelled (`RUN-104`, `INV-12`).
    pub async fn recv(&mut self) -> Option<BranchSubscriptionItem> {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return Some(item);
            }
            if self.terminated || self.sub_cancel.is_cancelled() {
                self.terminated = true;
                return None;
            }

            let async_notify = Arc::clone(&self.async_notify);
            let notified = async_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let batch = self.try_recv_batch(SUBSCRIPTION_CHANNEL_CAPACITY);
            if !batch.is_empty() {
                self.pending.extend(batch);
                return self.pending.pop_front();
            }
            if self.terminated || self.ring.is_closed() || self.sub_cancel.is_cancelled() {
                self.terminated = true;
                return None;
            }

            let sub_cancel = self.sub_cancel.clone();
            tokio::select! {
                biased;
                () = sub_cancel.cancelled() => {
                    self.terminated = true;
                    return None;
                }
                () = &mut notified => {}
            }
        }
    }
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
            let is_abstract = type_name.is_some_and(|tn| {
                matches!(
                    schema.types.get(tn),
                    Some(ExtendedType::Interface(_) | ExtendedType::Union(_))
                )
            });
            let effective_type = resolve_runtime_object_type(schema, type_name, &map);
            if is_abstract && effective_type.is_none() {
                return Value::Null;
            }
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
    let declared_name = declared?;
    match schema.types.get(declared_name) {
        Some(ExtendedType::Object(_)) => Some(declared_name.to_owned()),
        Some(ExtendedType::Interface(_) | ExtendedType::Union(_)) => {
            let raw_tn = obj
                .get("__typename")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?;
            if matches!(schema.types.get(raw_tn), Some(ExtendedType::Object(_)))
                && crate::exec::assembly::schema_type_matches(schema, declared_name, raw_tn)
            {
                Some(raw_tn.to_owned())
            } else {
                None
            }
        }
        _ => Some(declared_name.to_owned()),
    }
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

    // spec: SEC-085, INV-04
    #[test]
    fn m20_batch2a_resolve_runtime_object_type_ignores_spoof_and_fails_closed_abstract() {
        let sdl = r#"
            directive @pii on FIELD_DEFINITION
            interface Node { id: ID! }
            type SecretItem implements Node { id: ID! email: String @pii }
            type SafeItem implements Node { id: ID! label: String }
            type Query { ping: Boolean }
        "#;
        let schema = apollo_compiler::Schema::parse(sdl, "sub_m20.graphql")
            .unwrap()
            .validate()
            .unwrap();
        let redactor = Redactor::new();

        // Spoofed `__typename: "SafeItem"` on concrete `SecretItem` is ignored -> PII still masked.
        let spoof = json!({ "__typename": "SafeItem", "id": "1", "email": "alice@secret.test" });
        let out_obj = scrub_event_json(
            spoof,
            &schema,
            Some("SecretItem"),
            None,
            false,
            &redactor,
            0,
        );
        assert_eq!(out_obj["email"], json!("***"));

        // Abstract `Node` missing `__typename` fails closed to `Null`.
        let missing = json!({ "id": "1", "email": "alice@secret.test" });
        assert_eq!(
            scrub_event_json(missing, &schema, Some("Node"), None, false, &redactor, 0),
            serde_json::Value::Null
        );
    }
}
