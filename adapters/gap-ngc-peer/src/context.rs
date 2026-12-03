//! `INV-20` peer `CallContext` loop, hop-ceiling, deadline-margin, and cost-budget guards (`FED-009`, `NGC-042`, `INV-12`).

use std::collections::BTreeMap;
use std::time::Duration;

use gap_core::clock::Clock;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_proto::ngc::v1::{CallContext, Principal};
use tokio::time::Instant;

use crate::config::MAX_ALLOWED_HOPS;
use crate::error::{forbidden_error, hop_limit_error, loop_detected_error};
use crate::security::{
    contains_sensitive_credential_value, is_safe_header_val, is_sensitive_header_or_attr_key,
};

/// Validates incoming `CallContext` against `INV-20` loop & hop bounds, subtracts `deadline_margin`
/// (`INV-12`), decrements `remaining_cost_units`, increments `hop_count += 1`, appends `local_node_id`
/// to `trace_path`, and scrubs sensitive principal attributes (`FED-009`, `NGC-042`, `SEC-011`).
///
/// # Errors
///
/// - [`NgcErrorCode::FailedPrecondition`] (`GAP_LOOP_DETECTED`) if `local_node_id` or `remote_node_id` is in `trace_path`
/// - [`NgcErrorCode::FailedPrecondition`] (`GAP_HOP_LIMIT`) if `hop_count + 1 > max_hops`
/// - [`NgcErrorCode::DeadlineExceeded`] if the post-margin deadline is already `<= now`
/// - [`NgcErrorCode::InvalidArgument`] if `tenant_id` is empty or `local_node_id` / `max_hops` is invalid
/// - [`NgcErrorCode::PermissionDenied`] if `scope.tenant_id` conflicts with `incoming.tenant_id` (`INV-09`)
/// - [`NgcErrorCode::ResourceExhausted`] if `cost_units > remaining_cost_units` when a positive budget is active
#[allow(clippy::too_many_arguments)]
pub fn prepare_peer_call_context(
    incoming: Option<&CallContext>,
    scope: &CallScope,
    local_node_id: &str,
    remote_node_id: Option<&str>,
    max_hops: u8,
    deadline_margin: Duration,
    cost_units: u32,
    clock: &dyn Clock,
) -> NgcResult<CallContext> {
    if scope.cancel.is_cancelled() {
        return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
    }

    let local_id = local_node_id.trim();
    if local_id.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "local_node_id must not be empty",
        ));
    }
    if !(1..=MAX_ALLOWED_HOPS).contains(&max_hops) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("max_hops must be within 1..={MAX_ALLOWED_HOPS}"),
        ));
    }

    let scope_tenant = scope.tenant_id.trim();
    let incoming_tenant = incoming.map_or("", |c| c.tenant_id.trim());
    if !scope_tenant.is_empty() && !incoming_tenant.is_empty() && scope_tenant != incoming_tenant {
        return Err(forbidden_error());
    }
    let tenant_id = if !scope_tenant.is_empty() {
        scope_tenant.to_owned()
    } else if !incoming_tenant.is_empty() {
        incoming_tenant.to_owned()
    } else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "tenant_id is required for federated peer calls (INV-09)",
        ));
    };

    let base_ctx = incoming.cloned().unwrap_or_default();

    for visited in &base_ctx.trace_path {
        if visited == local_id {
            return Err(loop_detected_error(local_id));
        }
        if let Some(remote) = remote_node_id
            && !remote.is_empty()
            && visited == remote
        {
            return Err(loop_detected_error(remote));
        }
    }

    let next_hop = base_ctx
        .hop_count
        .checked_add(1)
        .ok_or_else(|| hop_limit_error(u32::MAX, max_hops))?;
    if next_hop > u32::from(max_hops) {
        return Err(hop_limit_error(next_hop, max_hops));
    }

    let now_ms = clock.unix_millis();
    let now_inst = Instant::now();
    if scope.deadline <= now_inst {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "call deadline already exceeded",
        ));
    }
    let scope_rem_ms = scope
        .deadline
        .saturating_duration_since(now_inst)
        .as_millis();
    let scope_deadline_ms = now_ms.saturating_add(i64::try_from(scope_rem_ms).unwrap_or(i64::MAX));
    let min_deadline_ms = if base_ctx.deadline_unix_ms > 0 {
        base_ctx.deadline_unix_ms.min(scope_deadline_ms)
    } else {
        scope_deadline_ms
    };
    let margin_ms = i64::try_from(deadline_margin.as_millis()).unwrap_or(i64::MAX);
    let effective_deadline_ms = min_deadline_ms.saturating_sub(margin_ms);
    if effective_deadline_ms <= now_ms {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "peer call deadline exceeded after subtracting RPC margin (INV-12)",
        ));
    }

    let next_cost_units = if cost_units > 0 {
        if base_ctx.remaining_cost_units < cost_units {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                "remaining_cost_units exhausted before outbound peer RPC",
            ));
        }
        base_ctx.remaining_cost_units - cost_units
    } else {
        base_ctx.remaining_cost_units
    };

    let mut next_trace_path = base_ctx.trace_path;
    next_trace_path.push(local_id.to_owned());

    let request_id = sanitize_context_propagation_field(&scope.request_id, base_ctx.request_id);
    let traceparent = sanitize_context_propagation_field(&scope.traceparent, base_ctx.traceparent);
    let idempotency_key = if contains_sensitive_credential_value(&base_ctx.idempotency_key)
        || !is_safe_header_val(&base_ctx.idempotency_key)
    {
        String::new()
    } else {
        base_ctx.idempotency_key
    };

    let principal = base_ctx.principal.map(sanitize_principal);

    Ok(CallContext {
        tenant_id,
        request_id,
        traceparent,
        deadline_unix_ms: effective_deadline_ms,
        remaining_cost_units: next_cost_units,
        principal,
        hop_count: next_hop,
        trace_path: next_trace_path,
        idempotency_key,
        // Never forward the calling aggregator's local `snapshot_generation` as a pin for the
        // remote peer; `PeerConnector::prepare_ctx` applies `config.pinned_snapshot_generation.unwrap_or(0)`
        // (`FED-005`, `INV-01`).
        snapshot_generation: 0,
    })
}

fn sanitize_context_propagation_field(scope_val: &str, base_val: String) -> String {
    if !scope_val.trim().is_empty() {
        if !contains_sensitive_credential_value(scope_val) && is_safe_header_val(scope_val) {
            return scope_val.to_owned();
        }
        return String::new();
    }
    if !base_val.trim().is_empty()
        && !contains_sensitive_credential_value(&base_val)
        && is_safe_header_val(&base_val)
    {
        return base_val;
    }
    String::new()
}

fn sanitize_principal(mut p: Principal) -> Principal {
    if contains_sensitive_credential_value(&p.id) {
        p.id.clear();
    }
    p.delegation_chain
        .retain(|d| !contains_sensitive_credential_value(d));
    p.scopes.retain(|s| !contains_sensitive_credential_value(s));
    let mut clean_attrs = BTreeMap::new();
    for (k, v) in p.attributes {
        if !is_sensitive_header_or_attr_key(&k) && !contains_sensitive_credential_value(&v) {
            clean_attrs.insert(k, v);
        }
    }
    p.attributes = clean_attrs.into_iter().collect();
    p
}
