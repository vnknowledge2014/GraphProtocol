//! [`IdempotencyStore`] implementation backed by SurrealDB 3.x (`RUN-072`, `ADR-020`, `INV-09`).
//!
//! Supports both the shared deterministic [`InMemorySurrealEngine`] (seamless sharing with
//! [`SurrealContextStore`]) and remote `/sql` execution over any [`SurrealTransport`] via
//! parameterized, CAS-fenced SurrealQL transactions implementing the 3-state machine
//! (`InProgress` / `Completed` / `Failed`) and stuck-lease TTL takeover.

use std::sync::Arc;
use std::time::Duration;

use gap_core::clock::{Clock, Timestamp};
use gap_core::ids::TenantScope;
use serde_json::Value as JsonValue;

use crate::audit::canonical::hex_encode_32;
use crate::error::StoreError;
use crate::idempotency::{
    IdempotencyOutcome, IdempotencyRecord, IdempotencyStatus, IdempotencyStore,
    request_fingerprint, validate_idempotency_key,
};
use crate::state_model::{
    idempotency_check_or_reserve_on_state, idempotency_complete_on_state,
    idempotency_fail_on_state, idempotency_get_on_state, idempotency_purge_expired_on_state,
    idempotency_release_on_state,
};
use crate::surreal::context::SurrealContextStore;
use crate::surreal::schema::tenant_record_key;
use crate::surreal::transport::{
    InMemorySurrealEngine, SharedEngine, SurrealTransport, decode_hex_32, surreal_literal_str,
    surreal_opt_str, surreal_result_rows, surreal_statement_result,
};

const MAX_SURREAL_CAS_RETRIES: usize = 16;

#[derive(Clone)]
enum IdempotencyBackend {
    Engine(SharedEngine),
    Transport(Arc<dyn SurrealTransport>),
}

/// SurrealDB 3.x 3-state CAS [`IdempotencyStore`] (`InProgress` / `Completed` / `Failed`).
#[derive(Clone)]
pub struct SurrealIdempotencyStore {
    backend: IdempotencyBackend,
    clock: Arc<dyn Clock>,
    replica_id: Option<String>,
    lease_ttl: Option<Duration>,
}

impl std::fmt::Debug for SurrealIdempotencyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SurrealIdempotencyStore")
            .field(
                "mode",
                match &self.backend {
                    IdempotencyBackend::Engine(_) => &"engine",
                    IdempotencyBackend::Transport(_) => &"transport",
                },
            )
            .field("replica_id", &self.replica_id)
            .finish_non_exhaustive()
    }
}

impl SurrealIdempotencyStore {
    /// Creates an isolated in-memory [`SurrealIdempotencyStore`].
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            backend: IdempotencyBackend::Engine(Arc::new(InMemorySurrealEngine::new())),
            clock,
            replica_id: None,
            lease_ttl: None,
        }
    }

    /// Creates a [`SurrealIdempotencyStore`] sharing state and clock with [`SurrealContextStore`].
    #[must_use]
    pub fn from_context_store(context: &SurrealContextStore) -> Self {
        Self {
            backend: IdempotencyBackend::Engine(context.shared_engine()),
            clock: Arc::clone(context.clock()),
            replica_id: None,
            lease_ttl: None,
        }
    }

    /// Creates a [`SurrealIdempotencyStore`] backed by a remote SurrealDB 3.x `/sql`
    /// [`SurrealTransport`].
    #[must_use]
    pub fn with_transport(transport: Arc<dyn SurrealTransport>, clock: Arc<dyn Clock>) -> Self {
        Self {
            backend: IdempotencyBackend::Transport(transport),
            clock,
            replica_id: None,
            lease_ttl: None,
        }
    }

    /// Enables fenced replica ownership and stuck-lease TTL takeover on this handle.
    pub fn with_replica_lease(
        mut self,
        replica_id: impl Into<String>,
        lease_ttl: Duration,
    ) -> Result<Self, StoreError> {
        let rid = replica_id.into();
        if rid.trim().is_empty() || rid.len() > 256 {
            return Err(StoreError::Invalid {
                field: "replica_id",
                reason: "replica_id must be 1..=256 non-whitespace bytes",
            });
        }
        if lease_ttl.is_zero() {
            return Err(StoreError::Invalid {
                field: "lease_ttl",
                reason: "lease_ttl must be greater than zero",
            });
        }
        self.replica_id = Some(rid);
        self.lease_ttl = Some(lease_ttl);
        Ok(self)
    }

    /// Convenience helper hashing `payload_bytes` with BLAKE3 before checking/reserving.
    pub fn check_or_reserve_payload(
        &self,
        tenant: &TenantScope,
        key: &str,
        payload_bytes: &[u8],
        expires_at: Timestamp,
    ) -> Result<IdempotencyOutcome, StoreError> {
        self.check_or_reserve(tenant, key, request_fingerprint(payload_bytes), expires_at)
    }

    fn compute_lease_expiry(&self, now: Timestamp, expires_at: Timestamp) -> Option<Timestamp> {
        let ttl = self.lease_ttl?;
        let ttl_nanos = i128::try_from(ttl.as_nanos()).ok()?;
        let candidate = now.unix_nanos().saturating_add(ttl_nanos);
        let bounded = candidate.min(expires_at.unix_nanos());
        Timestamp::from_unix_nanos(bounded).ok()
    }
}

impl IdempotencyStore for SurrealIdempotencyStore {
    fn check_or_reserve(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        expires_at: Timestamp,
    ) -> Result<IdempotencyOutcome, StoreError> {
        let now = self.clock.now_timestamp();
        let lease_expires_at = self.compute_lease_expiry(now, expires_at);
        match &self.backend {
            IdempotencyBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                Ok(idempotency_check_or_reserve_on_state(
                    &mut guard.core,
                    tenant.tenant().as_str(),
                    key,
                    request_hash,
                    now,
                    expires_at,
                    self.replica_id.as_deref(),
                    lease_expires_at,
                )?
                .outcome)
            }
            IdempotencyBackend::Transport(transport) => transport_check_or_reserve(
                transport.as_ref(),
                tenant.tenant().as_str(),
                key,
                request_hash,
                now,
                expires_at,
                self.replica_id.as_deref(),
                lease_expires_at,
            ),
        }
    }

    fn complete(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        match &self.backend {
            IdempotencyBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                idempotency_complete_on_state(
                    &mut guard.core,
                    tenant.tenant().as_str(),
                    key,
                    request_hash,
                    result_ref,
                    now,
                    self.replica_id.as_deref(),
                )
            }
            IdempotencyBackend::Transport(transport) => transport_finish(
                transport.as_ref(),
                tenant.tenant().as_str(),
                key,
                request_hash,
                IdempotencyStatus::Completed,
                result_ref,
                now,
                self.replica_id.as_deref(),
            ),
        }
    }

    fn mark_failed(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        match &self.backend {
            IdempotencyBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                idempotency_fail_on_state(
                    &mut guard.core,
                    tenant.tenant().as_str(),
                    key,
                    request_hash,
                    result_ref,
                    now,
                    self.replica_id.as_deref(),
                )
            }
            IdempotencyBackend::Transport(transport) => transport_finish(
                transport.as_ref(),
                tenant.tenant().as_str(),
                key,
                request_hash,
                IdempotencyStatus::Failed,
                result_ref,
                now,
                self.replica_id.as_deref(),
            ),
        }
    }

    fn get(
        &self,
        tenant: &TenantScope,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StoreError> {
        let now = self.clock.now_timestamp();
        match &self.backend {
            IdempotencyBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                idempotency_get_on_state(&mut guard.core, tenant.tenant().as_str(), key, now)
            }
            IdempotencyBackend::Transport(transport) => {
                transport_get(transport.as_ref(), tenant.tenant().as_str(), key, now)
            }
        }
    }

    fn release_in_progress(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        match &self.backend {
            IdempotencyBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                idempotency_release_on_state(
                    &mut guard.core,
                    tenant.tenant().as_str(),
                    key,
                    request_hash,
                    self.replica_id.as_deref(),
                )
            }
            IdempotencyBackend::Transport(transport) => transport_release(
                transport.as_ref(),
                tenant.tenant().as_str(),
                key,
                request_hash,
                self.replica_id.as_deref(),
            ),
        }
    }

    fn purge_expired(&self, tenant: &TenantScope, now: Timestamp) -> Result<u64, StoreError> {
        match &self.backend {
            IdempotencyBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                Ok(idempotency_purge_expired_on_state(
                    &mut guard.core,
                    tenant.tenant().as_str(),
                    now,
                ))
            }
            IdempotencyBackend::Transport(transport) => {
                transport_purge_expired(transport.as_ref(), tenant.tenant().as_str(), now)
            }
        }
    }
}

impl IdempotencyStore for SurrealContextStore {
    fn check_or_reserve(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        expires_at: Timestamp,
    ) -> Result<IdempotencyOutcome, StoreError> {
        let now = self.clock.now_timestamp();
        let mut guard = self.engine.write()?;
        Ok(idempotency_check_or_reserve_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            key,
            request_hash,
            now,
            expires_at,
            None,
            None,
        )?
        .outcome)
    }

    fn complete(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        let mut guard = self.engine.write()?;
        idempotency_complete_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            key,
            request_hash,
            result_ref,
            now,
            None,
        )
    }

    fn mark_failed(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = self.clock.now_timestamp();
        let mut guard = self.engine.write()?;
        idempotency_fail_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            key,
            request_hash,
            result_ref,
            now,
            None,
        )
    }

    fn get(
        &self,
        tenant: &TenantScope,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StoreError> {
        let now = self.clock.now_timestamp();
        let mut guard = self.engine.write()?;
        idempotency_get_on_state(&mut guard.core, tenant.tenant().as_str(), key, now)
    }

    fn release_in_progress(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        let mut guard = self.engine.write()?;
        idempotency_release_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            key,
            request_hash,
            None,
        )
    }

    fn purge_expired(&self, tenant: &TenantScope, now: Timestamp) -> Result<u64, StoreError> {
        let mut guard = self.engine.write()?;
        Ok(idempotency_purge_expired_on_state(
            &mut guard.core,
            tenant.tenant().as_str(),
            now,
        ))
    }
}

// ---------------------------------------------------------------------------
// SurrealQL `/sql` transport helpers (`INV-09`, injection-safe record IDs)
// ---------------------------------------------------------------------------

struct SurrealIdemRow {
    record: IdempotencyRecord,
    owner_replica: Option<String>,
    lease_expires_at_ms: Option<i64>,
    cas_version: u64,
}

fn parse_status(raw: &str) -> Result<IdempotencyStatus, StoreError> {
    match raw {
        "IN_PROGRESS" => Ok(IdempotencyStatus::InProgress),
        "COMPLETED" => Ok(IdempotencyStatus::Completed),
        "FAILED" => Ok(IdempotencyStatus::Failed),
        _ => Err(StoreError::Corrupt),
    }
}

fn parse_idem_row(row: &JsonValue, fallback_key: &str) -> Result<SurrealIdemRow, StoreError> {
    let key = row
        .get("idempotency_key")
        .and_then(JsonValue::as_str)
        .unwrap_or(fallback_key)
        .to_owned();
    let hash_hex = row
        .get("request_hash")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?;
    let request_hash = decode_hex_32(hash_hex)?;
    let status = parse_status(
        row.get("status")
            .and_then(JsonValue::as_str)
            .ok_or(StoreError::Corrupt)?,
    )?;
    let result_ref = row
        .get("result_ref")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let expires_at_ms = row
        .get("expires_at_ms")
        .and_then(JsonValue::as_i64)
        .ok_or(StoreError::Corrupt)?;
    let expires_at = Timestamp::from_unix_millis(expires_at_ms).map_err(|_| StoreError::Corrupt)?;
    let owner_replica = row
        .get("owner_replica")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let lease_expires_at_ms = row.get("lease_expires_at_ms").and_then(JsonValue::as_i64);
    let cas_version = row
        .get("cas_version")
        .and_then(JsonValue::as_u64)
        .unwrap_or(1);

    Ok(SurrealIdemRow {
        record: IdempotencyRecord {
            key,
            request_hash,
            status,
            result_ref,
            expires_at,
        },
        owner_replica,
        lease_expires_at_ms,
        cas_version,
    })
}

fn fetch_idem_row(
    transport: &dyn SurrealTransport,
    rec_id: &str,
    key: &str,
) -> Result<Option<SurrealIdemRow>, StoreError> {
    let sql = format!("SELECT * FROM {rec_id};");
    let resp = transport.execute_surrealql(&sql)?;
    let res = surreal_statement_result(&resp, 0)?;
    let rows = surreal_result_rows(res)?;
    match rows.first() {
        Some(row) => parse_idem_row(row, key).map(Some),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn transport_check_or_reserve(
    transport: &dyn SurrealTransport,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    now: Timestamp,
    expires_at: Timestamp,
    replica_id: Option<&str>,
    lease_expires_at: Option<Timestamp>,
) -> Result<IdempotencyOutcome, StoreError> {
    validate_idempotency_key(key)?;
    let rec_id = tenant_record_key("idempotency_keys", tenant_str, key);
    let owner_lit = surreal_opt_str(replica_id)?;
    let lease_lit =
        lease_expires_at.map_or_else(|| "NONE".to_owned(), |ts| ts.unix_millis().to_string());
    let exp_rfc_lit = surreal_literal_str(&expires_at.to_string())?;
    let exp_ms = expires_at.unix_millis();

    for _attempt in 0..MAX_SURREAL_CAS_RETRIES {
        let existing = fetch_idem_row(transport, &rec_id, key)?;
        if let Some(ref row) = existing
            && row.record.expires_at > now
        {
            if row.record.request_hash != request_hash {
                return Ok(IdempotencyOutcome::Conflict);
            }
            match row.record.status {
                IdempotencyStatus::Completed => {
                    return Ok(IdempotencyOutcome::Replay {
                        result_ref: row.record.result_ref.clone(),
                    });
                }
                IdempotencyStatus::InProgress => {
                    let lease_expired = row
                        .lease_expires_at_ms
                        .is_some_and(|exp_ms_val| now.unix_millis() >= exp_ms_val);
                    if !lease_expired {
                        return Ok(IdempotencyOutcome::InProgress);
                    }
                    if expires_at <= now {
                        return Err(StoreError::Invalid {
                            field: "expires_at",
                            reason: "must be in the future",
                        });
                    }
                    let next_ver = row.cas_version.saturating_add(1);
                    let sql = format!(
                        "UPDATE {rec_id} SET status = \"IN_PROGRESS\", owner_replica = {owner_lit}, \
                         lease_expires_at_ms = {lease_lit}, expires_at_rfc3339 = {exp_rfc_lit}, \
                         expires_at_ms = {exp_ms}, cas_version = {next_ver} \
                         WHERE cas_version = {} AND status = \"IN_PROGRESS\" RETURN AFTER;",
                        row.cas_version
                    );
                    let resp = transport.execute_surrealql(&sql)?;
                    let updated = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
                    if !updated.is_empty() {
                        return Ok(IdempotencyOutcome::Reserved);
                    }
                    continue;
                }
                IdempotencyStatus::Failed => {
                    if expires_at <= now {
                        return Err(StoreError::Invalid {
                            field: "expires_at",
                            reason: "must be in the future",
                        });
                    }
                    let next_ver = row.cas_version.saturating_add(1);
                    let sql = format!(
                        "UPDATE {rec_id} SET status = \"IN_PROGRESS\", result_ref = NONE, \
                         owner_replica = {owner_lit}, lease_expires_at_ms = {lease_lit}, \
                         expires_at_rfc3339 = {exp_rfc_lit}, expires_at_ms = {exp_ms}, \
                         cas_version = {next_ver} \
                         WHERE cas_version = {} AND status = \"FAILED\" RETURN AFTER;",
                        row.cas_version
                    );
                    let resp = transport.execute_surrealql(&sql)?;
                    let updated = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
                    if !updated.is_empty() {
                        return Ok(IdempotencyOutcome::Reserved);
                    }
                    continue;
                }
            }
        }

        if expires_at <= now {
            return Err(StoreError::Invalid {
                field: "expires_at",
                reason: "must be in the future",
            });
        }

        if let Some(expired_row) = existing {
            let hash_lit = surreal_literal_str(&hex_encode_32(&request_hash))?;
            let next_ver = expired_row.cas_version.saturating_add(1);
            let sql = format!(
                "UPDATE {rec_id} SET request_hash = {hash_lit}, status = \"IN_PROGRESS\", \
                 result_ref = NONE, owner_replica = {owner_lit}, \
                 lease_expires_at_ms = {lease_lit}, expires_at_rfc3339 = {exp_rfc_lit}, \
                 expires_at_ms = {exp_ms}, cas_version = {next_ver} \
                 WHERE cas_version = {} RETURN AFTER;",
                expired_row.cas_version
            );
            let resp = transport.execute_surrealql(&sql)?;
            let updated = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
            if !updated.is_empty() {
                return Ok(IdempotencyOutcome::Reserved);
            }
            continue;
        }

        let content = serde_json::json!({
            "tenant": tenant_str,
            "idempotency_key": key,
            "request_hash": hex_encode_32(&request_hash),
            "status": "IN_PROGRESS",
            "result_ref": null,
            "owner_replica": replica_id,
            "lease_expires_at_ms": lease_expires_at.map(|ts| ts.unix_millis()),
            "expires_at_rfc3339": expires_at.to_string(),
            "expires_at_ms": exp_ms,
            "cas_version": 1,
        });
        let sql = format!("CREATE {rec_id} CONTENT {content};");
        match transport.execute_surrealql(&sql) {
            Ok(resp) => {
                let _ = surreal_statement_result(&resp, 0)?;
                return Ok(IdempotencyOutcome::Reserved);
            }
            Err(StoreError::Conflict) => continue,
            Err(err) => return Err(err),
        }
    }

    Err(StoreError::Conflict)
}

#[allow(clippy::too_many_arguments)]
fn transport_finish(
    transport: &dyn SurrealTransport,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    target_status: IdempotencyStatus,
    result_ref: Option<&str>,
    now: Timestamp,
    replica_id: Option<&str>,
) -> Result<(), StoreError> {
    validate_idempotency_key(key)?;
    let rec_id = tenant_record_key("idempotency_keys", tenant_str, key);
    let Some(row) = fetch_idem_row(transport, &rec_id, key)? else {
        return Err(StoreError::NotFound);
    };
    if row.record.expires_at <= now {
        return Err(StoreError::NotFound);
    }
    if row.record.request_hash != request_hash
        || row.record.status != IdempotencyStatus::InProgress
        || replica_id.is_some_and(|caller| row.owner_replica.as_deref() != Some(caller))
    {
        return Err(StoreError::Conflict);
    }

    let status_lit = surreal_literal_str(target_status.as_str())?;
    let res_lit = surreal_opt_str(result_ref)?;
    let next_ver = row.cas_version.saturating_add(1);
    let sql = format!(
        "UPDATE {rec_id} SET status = {status_lit}, result_ref = {res_lit}, \
         owner_replica = NONE, lease_expires_at_ms = NONE, cas_version = {next_ver} \
         WHERE cas_version = {} AND status = \"IN_PROGRESS\" RETURN AFTER;",
        row.cas_version
    );
    let resp = transport.execute_surrealql(&sql)?;
    let updated = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
    if updated.is_empty() {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

fn transport_get(
    transport: &dyn SurrealTransport,
    tenant_str: &str,
    key: &str,
    now: Timestamp,
) -> Result<Option<IdempotencyRecord>, StoreError> {
    validate_idempotency_key(key)?;
    let rec_id = tenant_record_key("idempotency_keys", tenant_str, key);
    let Some(row) = fetch_idem_row(transport, &rec_id, key)? else {
        return Ok(None);
    };
    if row.record.expires_at > now {
        Ok(Some(row.record))
    } else {
        Ok(None)
    }
}

fn transport_release(
    transport: &dyn SurrealTransport,
    tenant_str: &str,
    key: &str,
    request_hash: [u8; 32],
    replica_id: Option<&str>,
) -> Result<(), StoreError> {
    validate_idempotency_key(key)?;
    let rec_id = tenant_record_key("idempotency_keys", tenant_str, key);
    let Some(row) = fetch_idem_row(transport, &rec_id, key)? else {
        return Ok(());
    };
    if row.record.status == IdempotencyStatus::InProgress
        && row.record.request_hash == request_hash
        && replica_id.is_none_or(|caller| row.owner_replica.as_deref() == Some(caller))
    {
        let sql = format!(
            "DELETE {rec_id} WHERE cas_version = {} AND status = \"IN_PROGRESS\";",
            row.cas_version
        );
        let resp = transport.execute_surrealql(&sql)?;
        let _ = surreal_statement_result(&resp, 0)?;
    }
    Ok(())
}

fn transport_purge_expired(
    transport: &dyn SurrealTransport,
    tenant_str: &str,
    now: Timestamp,
) -> Result<u64, StoreError> {
    let tenant_lit = surreal_literal_str(tenant_str)?;
    let now_ms = now.unix_millis();
    let sql = format!(
        "DELETE idempotency_keys WHERE tenant = {tenant_lit} AND expires_at_ms <= {now_ms} RETURN BEFORE;"
    );
    let resp = transport.execute_surrealql(&sql)?;
    let deleted = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
    Ok(u64::try_from(deleted.len()).unwrap_or(u64::MAX))
}
