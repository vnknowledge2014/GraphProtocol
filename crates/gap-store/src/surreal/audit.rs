//! BLAKE3 hash-chained [`AuditLog`] implementation backed by SurrealDB 3.x (`SEC-090`,
//! `SEC-092`, `INV-09`, `INV-14`, `ADR-020`).

use std::sync::Arc;

use gap_core::clock::Timestamp;
use serde_json::Value as JsonValue;

use crate::audit::canonical::{
    GENESIS_HASH, chain_storage_key, compute_record_hash, hex_encode_32, validate_entry,
    verify_ordered_records,
};
use crate::audit::{AuditChain, AuditEntry, AuditLog, AuditRecord, AuditVerifyReport};
use crate::error::StoreError;
use crate::state_model::{audit_append_on_state, audit_head_on_state, audit_verify_on_state};
use crate::surreal::context::SurrealContextStore;
use crate::surreal::schema::tenant_record_key;
use crate::surreal::transport::{
    InMemorySurrealEngine, SharedEngine, SurrealTransport, decode_hex_32, surreal_literal_str,
    surreal_result_rows, surreal_statement_result,
};

const MAX_AUDIT_CAS_RETRIES: usize = 16;

#[derive(Clone)]
enum AuditBackend {
    Engine(SharedEngine),
    Transport(Arc<dyn SurrealTransport>),
}

/// SurrealDB 3.x monotonic BLAKE3 hash-chained [`AuditLog`].
#[derive(Clone)]
pub struct SurrealAuditLog {
    backend: AuditBackend,
}

impl std::fmt::Debug for SurrealAuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SurrealAuditLog")
            .field(
                "mode",
                match &self.backend {
                    AuditBackend::Engine(_) => &"engine",
                    AuditBackend::Transport(_) => &"transport",
                },
            )
            .finish_non_exhaustive()
    }
}

impl SurrealAuditLog {
    /// Creates an isolated in-memory [`SurrealAuditLog`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            backend: AuditBackend::Engine(Arc::new(InMemorySurrealEngine::new())),
        }
    }

    /// Creates a [`SurrealAuditLog`] sharing state with an existing [`SurrealContextStore`].
    #[must_use]
    pub fn from_context_store(context: &SurrealContextStore) -> Self {
        Self {
            backend: AuditBackend::Engine(context.shared_engine()),
        }
    }

    /// Creates a [`SurrealAuditLog`] backed by a remote SurrealDB 3.x `/sql` [`SurrealTransport`].
    #[must_use]
    pub fn with_transport(transport: Arc<dyn SurrealTransport>) -> Self {
        Self {
            backend: AuditBackend::Transport(transport),
        }
    }
}

impl Default for SurrealAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLog for SurrealAuditLog {
    fn append_chain(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        let key = chain_storage_key(chain);
        match &self.backend {
            AuditBackend::Engine(engine) => {
                let mut guard = engine.write()?;
                audit_append_on_state(&mut guard.core, &key, entry)
            }
            AuditBackend::Transport(transport) => {
                transport_audit_append(transport.as_ref(), &key, entry)
            }
        }
    }

    fn chain_head(&self, chain: &AuditChain) -> Result<Option<(u64, [u8; 32])>, StoreError> {
        let key = chain_storage_key(chain);
        match &self.backend {
            AuditBackend::Engine(engine) => {
                let guard = engine.read()?;
                Ok(audit_head_on_state(&guard.core, &key))
            }
            AuditBackend::Transport(transport) => transport_audit_head(transport.as_ref(), &key),
        }
    }

    fn verify_chain(
        &self,
        chain: &AuditChain,
        last_n: Option<u64>,
    ) -> Result<AuditVerifyReport, StoreError> {
        let key = chain_storage_key(chain);
        match &self.backend {
            AuditBackend::Engine(engine) => {
                let guard = engine.read()?;
                audit_verify_on_state(&guard.core, &key, last_n)
            }
            AuditBackend::Transport(transport) => {
                transport_audit_verify(transport.as_ref(), &key, last_n)
            }
        }
    }
}

impl AuditLog for SurrealContextStore {
    fn append_chain(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        let key = chain_storage_key(chain);
        let mut guard = self.engine.write()?;
        audit_append_on_state(&mut guard.core, &key, entry)
    }

    fn chain_head(&self, chain: &AuditChain) -> Result<Option<(u64, [u8; 32])>, StoreError> {
        let key = chain_storage_key(chain);
        let guard = self.engine.read()?;
        Ok(audit_head_on_state(&guard.core, &key))
    }

    fn verify_chain(
        &self,
        chain: &AuditChain,
        last_n: Option<u64>,
    ) -> Result<AuditVerifyReport, StoreError> {
        let key = chain_storage_key(chain);
        let guard = self.engine.read()?;
        audit_verify_on_state(&guard.core, &key, last_n)
    }
}

// ---------------------------------------------------------------------------
// SurrealQL `/sql` transport helpers (`SEC-090`, `SEC-092`)
// ---------------------------------------------------------------------------

fn transport_audit_head(
    transport: &dyn SurrealTransport,
    chain_key: &str,
) -> Result<Option<(u64, [u8; 32])>, StoreError> {
    let key_lit = surreal_literal_str(chain_key)?;
    let sql = format!(
        "SELECT seq, hash FROM audit WHERE tenant_chain_key = {key_lit} ORDER BY seq DESC LIMIT 1;"
    );
    let resp = transport.execute_surrealql(&sql)?;
    let rows = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let seq = row
        .get("seq")
        .and_then(JsonValue::as_u64)
        .ok_or(StoreError::Corrupt)?;
    let hash_hex = row
        .get("hash")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?;
    let hash = decode_hex_32(hash_hex)?;
    Ok(Some((seq, hash)))
}

fn transport_audit_append(
    transport: &dyn SurrealTransport,
    chain_key: &str,
    entry: &AuditEntry,
) -> Result<AuditRecord, StoreError> {
    validate_entry(entry)?;
    let actors_json = serde_json::to_string(&entry.actor_chain).map_err(|_| StoreError::Backend)?;

    for _attempt in 0..MAX_AUDIT_CAS_RETRIES {
        let (prev_seq, prev_hash) =
            transport_audit_head(transport, chain_key)?.unwrap_or((0, GENESIS_HASH));
        let seq = prev_seq.checked_add(1).ok_or(StoreError::QuotaExceeded)?;
        let hash = compute_record_hash(chain_key, seq, entry, &prev_hash)?;
        let rec_id = tenant_record_key("audit", chain_key, &seq.to_string());

        let content = serde_json::json!({
            "tenant_chain_key": chain_key,
            "seq": seq,
            "ts_unix_nanos": entry.ts.unix_nanos().to_string(),
            "actor_chain_json": actors_json,
            "action": entry.action,
            "resource": entry.resource,
            "decision": entry.decision,
            "details_json": entry.details_json,
            "prev_hash": hex_encode_32(&prev_hash),
            "hash": hex_encode_32(&hash),
        });
        let sql = format!("CREATE {rec_id} CONTENT {content};");
        match transport.execute_surrealql(&sql) {
            Ok(resp) => {
                let _ = surreal_statement_result(&resp, 0)?;
                return Ok(AuditRecord {
                    seq,
                    entry: entry.clone(),
                    prev_hash,
                    hash,
                });
            }
            Err(StoreError::Conflict) => continue,
            Err(err) => return Err(err),
        }
    }

    Err(StoreError::Conflict)
}

fn parse_audit_row(row: &JsonValue) -> Result<AuditRecord, StoreError> {
    let seq = row
        .get("seq")
        .and_then(JsonValue::as_u64)
        .ok_or(StoreError::Corrupt)?;
    let ts_str = row
        .get("ts_unix_nanos")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?;
    let ts_nanos: i128 = ts_str.parse().map_err(|_| StoreError::Corrupt)?;
    let ts = Timestamp::from_unix_nanos(ts_nanos).map_err(|_| StoreError::Corrupt)?;
    let actors_json = row
        .get("actor_chain_json")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?;
    let actor_chain: Vec<String> =
        serde_json::from_str(actors_json).map_err(|_| StoreError::Corrupt)?;
    let action = row
        .get("action")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?
        .to_owned();
    let resource = row
        .get("resource")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?
        .to_owned();
    let decision = row
        .get("decision")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?
        .to_owned();
    let details_json = row
        .get("details_json")
        .and_then(JsonValue::as_str)
        .ok_or(StoreError::Corrupt)?
        .to_owned();
    let prev_hash = decode_hex_32(
        row.get("prev_hash")
            .and_then(JsonValue::as_str)
            .ok_or(StoreError::Corrupt)?,
    )?;
    let hash = decode_hex_32(
        row.get("hash")
            .and_then(JsonValue::as_str)
            .ok_or(StoreError::Corrupt)?,
    )?;

    Ok(AuditRecord {
        seq,
        entry: AuditEntry {
            ts,
            actor_chain,
            action,
            resource,
            decision,
            details_json,
        },
        prev_hash,
        hash,
    })
}

fn transport_audit_verify(
    transport: &dyn SurrealTransport,
    chain_key: &str,
    last_n: Option<u64>,
) -> Result<AuditVerifyReport, StoreError> {
    let Some((max_seq, max_hash)) = transport_audit_head(transport, chain_key)? else {
        return Ok(AuditVerifyReport::Intact {
            head_seq: 0,
            head_hash: GENESIS_HASH,
        });
    };

    if matches!(last_n, Some(0)) {
        return Ok(AuditVerifyReport::Intact {
            head_seq: max_seq,
            head_hash: max_hash,
        });
    }

    let (start_seq, min_fetch_seq) = match last_n {
        Some(n) if max_seq > n => {
            let start = max_seq - n + 1;
            (start, start - 1)
        }
        _ => (1u64, 1u64),
    };

    let key_lit = surreal_literal_str(chain_key)?;
    let sql = format!(
        "SELECT * FROM audit WHERE tenant_chain_key = {key_lit} AND seq >= {min_fetch_seq} ORDER BY seq ASC;"
    );
    let resp = transport.execute_surrealql(&sql)?;
    let rows = surreal_result_rows(surreal_statement_result(&resp, 0)?)?;
    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        records.push(parse_audit_row(row)?);
    }

    let (initial_prev, verify_slice) = if min_fetch_seq < start_seq {
        let Some(pred) = records.iter().find(|r| r.seq == min_fetch_seq) else {
            return Ok(AuditVerifyReport::Inconsistent {
                seq: min_fetch_seq,
                reason: format!(
                    "missing predecessor seq {min_fetch_seq} required to anchor last_n window"
                ),
            });
        };
        let pred_hash = pred.hash;
        let filtered: Vec<AuditRecord> =
            records.into_iter().filter(|r| r.seq >= start_seq).collect();
        (pred_hash, filtered)
    } else {
        (GENESIS_HASH, records)
    };

    Ok(verify_ordered_records(
        chain_key,
        &verify_slice,
        start_seq,
        initial_prev,
    ))
}
