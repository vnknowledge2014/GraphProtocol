//! Mutation approval summaries, `TaskStore` `INPUT_REQUIRED` gate (`RUN-071`, `RUN-085`),
//! and Ed25519 `ApprovalProof` signing/verification (`NGC-032`).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use arc_swap::ArcSwap;

use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{ApprovalId, TaskId, TenantScope};
use gap_core::snapshot::SideEffectLevel;
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, base64url_decode, base64url_encode, blake3_hash,
    hex_encode,
};
use gap_store::tasks::{
    DEFAULT_APPROVAL_TTL_MS, TaskEventRecord, TaskRecord, TaskStatus, TaskStore,
    TaskTransitionRequest,
};
use serde::{Deserialize, Serialize};

const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";
const APPROVAL_PROOF_DOMAIN_V2: &[u8] = b"gap-approval-v2";
const APPROVAL_CLOCK_SKEW_TOLERANCE_MS: i64 = 60_000;
const MAX_APPROVAL_REPLAY_ENTRIES: usize = 65_536;

/// Default maximum accepted age for a signed [`ApprovalProof`] (`NGC-032`, `RUN-085`).
pub const DEFAULT_MAX_APPROVAL_TTL_MS: i64 = DEFAULT_APPROVAL_TTL_MS;

/// Checks whether a JSON key name represents secret/credential material (`RUN-071`).
#[must_use]
pub fn is_sensitive_arg_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower == "key"
}

/// Recursively canonicalizes and clones `val` with sorted object keys (`INV-04`, `NGC-032`).
fn canonicalize_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

/// Recursively clones `val` while masking sensitive keys (`RUN-071`, `INV-15`).
#[must_use]
pub fn redact_sensitive_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                if is_sensitive_arg_key(k) {
                    out.insert(
                        k.clone(),
                        serde_json::Value::String("[REDACTED]".to_owned()),
                    );
                } else if let Some(v) = map.get(k) {
                    out.insert(k.clone(), redact_sensitive_json(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_sensitive_json).collect())
        }
        other => other.clone(),
    }
}

/// Computes the deterministic BLAKE3 digest binding `(operation, canonical_arguments)` (`NGC-032`).
#[must_use]
pub fn canonical_args_hash(operation: &str, args: &serde_json::Value) -> [u8; 32] {
    let canonical = canonicalize_json(args);
    let serialized = canonical.to_string();
    let mut payload = Vec::with_capacity(operation.len() + 1 + serialized.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(serialized.as_bytes());
    blake3_hash(&payload)
}

/// Generates a deterministic, template-only human approval summary without model text and with
/// sensitive arguments redacted (`RUN-071`, `SEC-083`).
#[must_use]
pub fn deterministic_approval_summary(
    operation: &str,
    target_branch: &str,
    side_effect: SideEffectLevel,
    args: &serde_json::Value,
) -> String {
    let redacted = redact_sensitive_json(args);
    let side_effect_label = match side_effect {
        SideEffectLevel::None => "NONE",
        SideEffectLevel::Reversible => "REVERSIBLE",
        SideEffectLevel::Irreversible => "IRREVERSIBLE",
        SideEffectLevel::Unknown => "UNKNOWN",
    };
    format!(
        "Approval required for mutation `{operation}` on branch `{target_branch}` (sideEffect={side_effect_label}): arguments={redacted}"
    )
}

fn push_len_prefixed(msg: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_le_bytes());
    msg.extend_from_slice(bytes);
}

fn validate_proof_field(value: &str, code: ErrorCode, field_name: &str) -> GapResult<()> {
    if value.is_empty() || value.contains('\0') {
        return Err(GapError::new(
            code,
            format!(
                "approval proof field `{field_name}` must be non-empty and contain no NUL bytes"
            ),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn approval_proof_signing_bytes_v2(
    tenant_id: &str,
    target_branch: &str,
    approval_id: &str,
    decided_by: &str,
    decided_at: Option<&prost_types::Timestamp>,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(&args_hash);
    let (secs, nanos) = decided_at.map_or((0_i64, 0_i32), |t| (t.seconds, t.nanos));
    let mut msg = Vec::with_capacity(
        APPROVAL_PROOF_DOMAIN_V2.len()
            + tenant_id.len()
            + target_branch.len()
            + approval_id.len()
            + decided_by.len()
            + operation.len()
            + args_hex.len()
            + idempotency_key.len()
            + 64,
    );
    push_len_prefixed(&mut msg, APPROVAL_PROOF_DOMAIN_V2);
    push_len_prefixed(&mut msg, tenant_id.as_bytes());
    push_len_prefixed(&mut msg, target_branch.as_bytes());
    push_len_prefixed(&mut msg, approval_id.as_bytes());
    push_len_prefixed(&mut msg, decided_by.as_bytes());
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    push_len_prefixed(&mut msg, operation.as_bytes());
    push_len_prefixed(&mut msg, args_hex.as_bytes());
    push_len_prefixed(&mut msg, idempotency_key.as_bytes());
    msg
}

fn approval_proof_signing_bytes(
    approval_id: &str,
    decided_by: &str,
    decided_at: Option<&prost_types::Timestamp>,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(&args_hash);
    let (secs, nanos) = decided_at.map_or((0_i64, 0_i32), |t| (t.seconds, t.nanos));
    let mut msg = Vec::with_capacity(
        APPROVAL_PROOF_DOMAIN.len()
            + approval_id.len()
            + decided_by.len()
            + operation.len()
            + args_hex.len()
            + idempotency_key.len()
            + 32,
    );
    msg.extend_from_slice(APPROVAL_PROOF_DOMAIN);
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idempotency_key.as_bytes());
    msg
}

fn timestamp_to_prost(ts: Timestamp) -> prost_types::Timestamp {
    let total_nanos = ts.unix_nanos();
    let seconds = i64::try_from(total_nanos.div_euclid(1_000_000_000)).unwrap_or(0);
    let nanos = i32::try_from(total_nanos.rem_euclid(1_000_000_000)).unwrap_or(0);
    prost_types::Timestamp { seconds, nanos }
}

/// Signs a domain-separated (`gap-approval-v2`) length-prefixed NGC [`ApprovalProof`] bound to
/// `(tenant_id, target_branch, operation, args_hash, idempotency_key)` (`NGC-032`, `INV-09`, `RUN-071`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if identifiers/keys are empty or contain NUL bytes, or
/// [`ErrorCode::Internal`] on cryptographic signing failure.
#[allow(clippy::too_many_arguments)]
pub fn sign_approval_proof_v2(
    signing_key: &Ed25519SigningKey,
    tenant_id: &str,
    target_branch: &str,
    approval_id: &str,
    decided_by: &str,
    decided_at: Timestamp,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> GapResult<ApprovalProof> {
    validate_proof_field(tenant_id, ErrorCode::ValidationError, "tenant_id")?;
    validate_proof_field(target_branch, ErrorCode::ValidationError, "target_branch")?;
    validate_proof_field(approval_id, ErrorCode::ValidationError, "approval_id")?;
    validate_proof_field(decided_by, ErrorCode::ValidationError, "decided_by")?;
    validate_proof_field(operation, ErrorCode::ValidationError, "operation")?;
    validate_proof_field(
        idempotency_key,
        ErrorCode::ValidationError,
        "idempotency_key",
    )?;
    let prost_ts = timestamp_to_prost(decided_at);
    let message = approval_proof_signing_bytes_v2(
        tenant_id,
        target_branch,
        approval_id,
        decided_by,
        Some(&prost_ts),
        operation,
        args_hash,
        idempotency_key,
    );
    let sig = signing_key.sign(&message)?;
    Ok(ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: decided_by.to_owned(),
        decided_at: Some(prost_ts),
        signature: base64url_encode(&sig),
    })
}

/// Verifies a `gap-approval-v2` [`ApprovalProof`] signature, `(tenant_id, target_branch,
/// operation, args_hash, idempotency_key)` binding, TTL freshness against `now`, and optional
/// anti-replay consumption (`NGC-032`, `INV-09`).
///
/// # Errors
///
/// Returns [`ErrorCode::Forbidden`] when metadata is malformed or contains NUL bytes, the proof is
/// expired or unreasonably future-dated, Ed25519 verification fails, bindings mismatch, or the
/// proof was already replayed for `(tenant_id, approval_id)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_approval_proof_v2(
    verifying_key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    expected_tenant_id: &str,
    expected_target_branch: &str,
    expected_operation: &str,
    expected_args_hash: [u8; 32],
    expected_idempotency_key: &str,
    now: Timestamp,
    max_approval_ttl_ms: i64,
    replay_cache: Option<&ApprovalReplayGuard>,
) -> GapResult<()> {
    validate_proof_field(expected_tenant_id, ErrorCode::Forbidden, "tenant_id")?;
    validate_proof_field(
        expected_target_branch,
        ErrorCode::Forbidden,
        "target_branch",
    )?;
    validate_proof_field(&proof.approval_id, ErrorCode::Forbidden, "approval_id")?;
    validate_proof_field(&proof.decided_by, ErrorCode::Forbidden, "decided_by")?;
    validate_proof_field(expected_operation, ErrorCode::Forbidden, "operation")?;
    validate_proof_field(
        expected_idempotency_key,
        ErrorCode::Forbidden,
        "idempotency_key",
    )?;
    if max_approval_ttl_ms <= 0 {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "approval proof TTL must be positive",
        ));
    }
    let Some(decided_ts) = proof.decided_at.as_ref() else {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "incomplete approval proof metadata",
        ));
    };
    if !(0..1_000_000_000).contains(&decided_ts.nanos) {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "invalid approval proof timestamp nanoseconds",
        ));
    }
    let decided_ms = decided_ts
        .seconds
        .checked_mul(1_000)
        .and_then(|s| s.checked_add(i64::from(decided_ts.nanos / 1_000_000)))
        .ok_or_else(|| GapError::new(ErrorCode::Forbidden, "approval proof timestamp overflow"))?;
    let now_ms = now.unix_millis();
    if decided_ms > now_ms.saturating_add(APPROVAL_CLOCK_SKEW_TOLERANCE_MS) {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "approval proof decided_at is in the future",
        ));
    }
    if now_ms.saturating_sub(decided_ms) > max_approval_ttl_ms {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "approval proof expired",
        ));
    }

    let raw_sig = base64url_decode(&proof.signature)
        .map_err(|_| GapError::new(ErrorCode::Forbidden, "malformed approval proof signature"))?;
    let msg = approval_proof_signing_bytes_v2(
        expected_tenant_id,
        expected_target_branch,
        &proof.approval_id,
        &proof.decided_by,
        Some(decided_ts),
        expected_operation,
        expected_args_hash,
        expected_idempotency_key,
    );
    verifying_key.verify(&msg, &raw_sig).map_err(|_| {
        GapError::new(
            ErrorCode::Forbidden,
            "invalid approval proof signature or argument binding",
        )
    })?;

    if let Some(guard) = replay_cache
        && !guard.consume_once_for_tenant(
            expected_tenant_id,
            &proof.approval_id,
            expected_idempotency_key,
            now,
        )
    {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "approval proof replay rejected",
        ));
    }
    Ok(())
}

/// Signs a legacy `gap-approval-v1` NGC [`ApprovalProof`] bound to `(operation, args_hash, idempotency_key)` (`NGC-032`, `RUN-071`).
///
/// Prefer [`sign_approval_proof_v2`] so `tenant_id` and `target_branch` are cryptographically bound.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if identifiers/keys are empty or contain NUL bytes, or
/// [`ErrorCode::Internal`] on cryptographic signing failure.
pub fn sign_approval_proof(
    signing_key: &Ed25519SigningKey,
    approval_id: &str,
    decided_by: &str,
    decided_at: Timestamp,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> GapResult<ApprovalProof> {
    validate_proof_field(approval_id, ErrorCode::ValidationError, "approval_id")?;
    validate_proof_field(decided_by, ErrorCode::ValidationError, "decided_by")?;
    validate_proof_field(operation, ErrorCode::ValidationError, "operation")?;
    validate_proof_field(
        idempotency_key,
        ErrorCode::ValidationError,
        "idempotency_key",
    )?;
    let prost_ts = timestamp_to_prost(decided_at);
    let message = approval_proof_signing_bytes(
        approval_id,
        decided_by,
        Some(&prost_ts),
        operation,
        args_hash,
        idempotency_key,
    );
    let sig = signing_key.sign(&message)?;
    Ok(ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: decided_by.to_owned(),
        decided_at: Some(prost_ts),
        signature: base64url_encode(&sig),
    })
}

/// Verifies a legacy `gap-approval-v1` [`ApprovalProof`] signature, `(operation, args_hash, idempotency_key)` binding,
/// and anti-replay tracker (`NGC-032`).
///
/// Prefer [`verify_approval_proof_v2`] so `tenant_id`, `target_branch`, and TTL freshness are enforced.
///
/// # Errors
///
/// Returns [`ErrorCode::Forbidden`] when the proof is missing timestamp/signature, contains NUL bytes,
/// fails Ed25519 verification, binds different `(operation, args_hash, idempotency_key)`, or was already replayed.
pub fn verify_approval_proof(
    verifying_key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    expected_operation: &str,
    expected_args_hash: [u8; 32],
    expected_idempotency_key: &str,
    replay_cache: Option<&ApprovalReplayGuard>,
) -> GapResult<()> {
    if proof.decided_at.is_none() {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "incomplete approval proof metadata",
        ));
    }
    validate_proof_field(&proof.approval_id, ErrorCode::Forbidden, "approval_id")?;
    validate_proof_field(&proof.decided_by, ErrorCode::Forbidden, "decided_by")?;
    validate_proof_field(expected_operation, ErrorCode::Forbidden, "operation")?;
    validate_proof_field(
        expected_idempotency_key,
        ErrorCode::Forbidden,
        "idempotency_key",
    )?;
    let raw_sig = base64url_decode(&proof.signature)
        .map_err(|_| GapError::new(ErrorCode::Forbidden, "malformed approval proof signature"))?;
    let msg = approval_proof_signing_bytes(
        &proof.approval_id,
        &proof.decided_by,
        proof.decided_at.as_ref(),
        expected_operation,
        expected_args_hash,
        expected_idempotency_key,
    );
    verifying_key.verify(&msg, &raw_sig).map_err(|_| {
        GapError::new(
            ErrorCode::Forbidden,
            "invalid approval proof signature or argument binding",
        )
    })?;

    if let Some(guard) = replay_cache
        && !guard.consume_once(&proof.approval_id, expected_idempotency_key)
    {
        return Err(GapError::new(
            ErrorCode::Forbidden,
            "approval proof replay rejected",
        ));
    }
    Ok(())
}

const APPROVAL_REPLAY_SHARDS: usize = 64;

#[derive(Debug, Default, Clone)]
struct ReplayShard {
    entries: HashMap<(String, String), (String, i64)>,
    order: VecDeque<(i64, (String, String))>,
}

/// Lock-free, bounded, TTL-evicting anti-replay map keyed by `(tenant_id, approval_id)` (`NGC-032`, `INV-02`, `INV-09`).
///
/// Implemented with sharded `ArcSwap::rcu` (zero locks on hot path). Reusing the same
/// `(tenant_id, approval_id)` — even with a different `idempotency_key` — is rejected as a replay
/// attack, while matching an already-committed `idempotency_key` for idempotent response replay is
/// handled before replay consumption.
#[derive(Debug)]
pub struct ApprovalReplayGuard {
    shards: [ArcSwap<ReplayShard>; APPROVAL_REPLAY_SHARDS],
    per_shard_max_entries: usize,
    ttl_ms: i64,
}

impl Default for ApprovalReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalReplayGuard {
    /// Creates a bounded replay guard with default 24 h TTL and `65_536` entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_bounds(MAX_APPROVAL_REPLAY_ENTRIES, DEFAULT_APPROVAL_TTL_MS)
    }

    /// Creates a bounded replay guard with explicit total capacity and TTL in milliseconds.
    #[must_use]
    pub fn with_bounds(max_entries: usize, ttl_ms: i64) -> Self {
        Self {
            shards: std::array::from_fn(|_| ArcSwap::from_pointee(ReplayShard::default())),
            per_shard_max_entries: max_entries.max(1).div_ceil(APPROVAL_REPLAY_SHARDS).max(1),
            ttl_ms: ttl_ms.max(1),
        }
    }

    fn shard_index(tenant_id: &str, approval_id: &str) -> usize {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        for &b in tenant_id.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
        for &b in approval_id.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        (h as usize) % APPROVAL_REPLAY_SHARDS
    }

    fn evict_expired(shard: &mut ReplayShard, now_ms: i64) {
        while let Some((expires_at_ms, _)) = shard.order.front() {
            if *expires_at_ms > now_ms {
                break;
            }
            if let Some((exp, key)) = shard.order.pop_front()
                && shard
                    .entries
                    .get(&key)
                    .is_some_and(|(_, cur_exp)| *cur_exp == exp)
            {
                shard.entries.remove(&key);
            }
        }
    }

    /// Marks `(tenant_id, approval_id)` as consumed for `idempotency_key` at `now`;
    /// returns `false` if `(tenant_id, approval_id)` was already consumed (even under a different key).
    #[must_use]
    pub fn consume_once_for_tenant(
        &self,
        tenant_id: &str,
        approval_id: &str,
        idempotency_key: &str,
        now: Timestamp,
    ) -> bool {
        let now_ms = now.unix_millis();
        let expires_at_ms = now_ms.saturating_add(self.ttl_ms);
        let key = (tenant_id.to_owned(), approval_id.to_owned());
        let shard = &self.shards[Self::shard_index(tenant_id, approval_id)];
        let per_shard_cap = self.per_shard_max_entries;

        let mut inserted = false;
        shard.rcu(|current| {
            // Fast path: already recorded and not expired.
            if let Some((_, cur_exp)) = current.entries.get(&key)
                && *cur_exp > now_ms
            {
                inserted = false;
                return Arc::clone(current);
            }
            let mut next = (**current).clone();
            Self::evict_expired(&mut next, now_ms);
            if next.entries.contains_key(&key) {
                inserted = false;
                return Arc::new(next);
            }
            while next.entries.len() >= per_shard_cap {
                let Some((exp, old_key)) = next.order.pop_front() else {
                    break;
                };
                if next
                    .entries
                    .get(&old_key)
                    .is_some_and(|(_, cur_exp)| *cur_exp == exp)
                {
                    next.entries.remove(&old_key);
                }
            }
            next.entries
                .insert(key.clone(), (idempotency_key.to_owned(), expires_at_ms));
            next.order.push_back((expires_at_ms, key.clone()));
            inserted = true;
            Arc::new(next)
        });
        inserted
    }

    /// Marks `approval_id` as consumed for `idempotency_key` (legacy unscoped adapter);
    /// returns `false` on reuse even with a different `idempotency_key`.
    #[must_use]
    pub fn consume_once(&self, approval_id: &str, idempotency_key: &str) -> bool {
        self.consume_once_for_tenant(
            "",
            approval_id,
            idempotency_key,
            SystemClock.now_timestamp(),
        )
    }

    /// Records `(tenant_id, approval_id)` unconditionally at `now` (single-use regardless of key).
    #[must_use]
    pub fn record_approval_used_for_tenant(
        &self,
        tenant_id: &str,
        approval_id: &str,
        now: Timestamp,
    ) -> bool {
        self.consume_once_for_tenant(tenant_id, approval_id, "", now)
    }

    /// Records `approval_id` unconditionally (single-use regardless of key).
    #[must_use]
    pub fn record_approval_used(&self, approval_id: &str) -> bool {
        self.consume_once(approval_id, "")
    }
}

/// Disclosed bound-variable mutation step covered by a suspended pipeline approval (`FLOW-008`, `FLOW-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBoundStep {
    /// Pipeline step identifier.
    pub step_id: String,
    /// Target branch slug.
    pub target_branch: String,
    /// Target qualified operation (`<branch>.<name>`).
    pub operation: String,
    /// Deterministic per-leaf idempotency key (`<pipeline_idem_key>:<step_id>`).
    pub idempotency_key: String,
    /// Verified side-effect level.
    pub side_effect: SideEffectLevel,
    /// Whether `decided_by != requester_id` is mandatory for this step.
    pub four_eyes: bool,
    /// Deterministic redacted argument template (`RUN-071`, `SEC-085`).
    pub redacted_template: String,
}

/// Authorized per-step bound-variable approval grant minted upon `decideApproval(APPROVE)`
/// (`FLOW-008`, `FLOW-011`, `NGC-032`).
///
/// Strictly binds `(step_id, operation, idempotency_key)` to the human reviewer's
/// `approval_id`, `decided_by`, and `decided_at` (never a wildcard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundStepApprovalGrant {
    /// Approval identifier (`UUIDv7`) from the parent `PendingApproval`.
    pub approval_id: String,
    /// Original requesting principal ID.
    pub requester_id: String,
    /// Original requesting principal's delegation actor IDs (`SEC-012`, `INV-04`).
    pub requester_delegation: Vec<String>,
    /// Authenticated human approver principal ID.
    pub decided_by: String,
    /// Approval decision timestamp.
    pub decided_at: Timestamp,
    /// Covered pipeline step identifier.
    pub step_id: String,
    /// Covered qualified mutation operation (`<branch>.<name>`).
    pub operation: String,
    /// Covered deterministic per-leaf idempotency key.
    pub idempotency_key: String,
    /// Whether distinct-approver (`four_eyes`) enforcement applies.
    pub four_eyes: bool,
    /// Expiration timestamp inherited from `PendingApproval`.
    pub expires_at: Timestamp,
}

/// Durable metadata attached to a pending approval task (`RUN-071`, `RUN-085`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// Approval identifier (`UUIDv7`).
    pub approval_id: ApprovalId,
    /// Task identifier held in `TaskStatus::InputRequired`.
    pub task_id: TaskId,
    /// Requesting principal ID (checked against four-eyes approver).
    pub requester_id: String,
    /// Requesting principal's delegation actor IDs (checked against four-eyes approver, `SEC-012`, `INV-04`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requester_delegation: Vec<String>,
    /// Target operation (`<branch>.<name>`).
    pub operation: String,
    /// Deterministic hex digest of canonical arguments.
    pub args_hash_hex: String,
    /// Idempotency key bound to the pending mutation.
    pub idempotency_key: String,
    /// Deterministic, redacted summary presented to human reviewers.
    pub summary: String,
    /// Verified side-effect level.
    pub side_effect: SideEffectLevel,
    /// Whether `decided_by != requester_id` is mandatory.
    pub four_eyes: bool,
    /// Additional bound-variable mutation steps disclosed in the pipeline approval scope (`FLOW-008`, `FLOW-011`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_steps: Vec<PendingBoundStep>,
    /// Approval creation timestamp.
    pub created_at: Timestamp,
    /// Expiration timestamp (`created_at + 24h`, `RUN-085`).
    pub expires_at: Timestamp,
    /// Explicit rejection reason when rejected via `decideApproval(DENY)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_reason: Option<String>,
}

/// Pre-check outcome for `decideApproval(DENY)` before saga rollback runs (`FLOW-011`, `RUN-074`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRejectionPrep {
    /// Approval already expired (`reason = "approval_expired"`); returned before terminal
    /// store transition so saga rollback can run prior to [`ApprovalGate::finalize_rejection`].
    Expired {
        /// Current `INPUT_REQUIRED` task record.
        task: TaskRecord,
    },
    /// Validated `INPUT_REQUIRED` task ready for saga rollback and terminal `Rejected`/`Failed` finalization.
    Ready {
        /// Current `INPUT_REQUIRED` task record.
        task: TaskRecord,
        /// Effective rejection reason.
        reason: String,
    },
}

/// Human decision on a pending approval task (`RUN-071`, `RUN-085`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecisionOutcome {
    /// Approved with gateway Ed25519 signature ready to attach to the mutation retry.
    Approved {
        /// Task transitioned back to `WORKING`.
        task: TaskRecord,
        /// Signed proof bound to `(operation, args_hash, idempotency_key)`.
        proof: ApprovalProof,
    },
    /// Rejected either explicitly by reviewer or due to 24 h expiry (`reason = "approval_expired"`).
    Rejected {
        /// Terminal `REJECTED` task record.
        task: TaskRecord,
        /// Rejection reason (`"approval_expired"` or caller rejection reason).
        reason: String,
    },
}

/// Manages `TaskStore`-backed mutation approval tasks (`RUN-071`, `RUN-085`, `NGC-032`).
pub struct ApprovalGate {
    store: Arc<dyn TaskStore>,
    clock: Arc<dyn Clock>,
    signing_key: Ed25519SigningKey,
    ttl_ms: i64,
}

impl std::fmt::Debug for ApprovalGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalGate")
            .field("ttl_ms", &self.ttl_ms)
            .finish()
    }
}

impl ApprovalGate {
    /// Creates an [`ApprovalGate`] with default 24 h `approval.ttl` (`RUN-085`).
    #[must_use]
    pub fn new(
        store: Arc<dyn TaskStore>,
        clock: Arc<dyn Clock>,
        signing_key: Ed25519SigningKey,
    ) -> Self {
        Self {
            store,
            clock,
            signing_key,
            ttl_ms: DEFAULT_APPROVAL_TTL_MS,
        }
    }

    /// Overrides the default 24 h approval TTL in milliseconds.
    #[must_use]
    pub const fn with_ttl_ms(mut self, ttl_ms: i64) -> Self {
        self.ttl_ms = ttl_ms;
        self
    }

    /// Returns the [`Ed25519VerifyingKey`] distributed to high-risk connectors (`NGC-032`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if public key encoding fails.
    pub fn verifying_key(&self) -> GapResult<Ed25519VerifyingKey> {
        self.signing_key.verifying_key()
    }

    /// Opens an approval task in `SUBMITTED -> WORKING -> INPUT_REQUIRED` (`RUN-071`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns storage/validation errors mapped into [`GapError`].
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval(
        &self,
        tenant: &TenantScope,
        requester_id: &str,
        target_branch: &str,
        operation: &str,
        side_effect: SideEffectLevel,
        args: &serde_json::Value,
        idempotency_key: &str,
        four_eyes: bool,
    ) -> GapResult<PendingApproval> {
        self.request_approval_with_delegation(
            tenant,
            requester_id,
            &[],
            target_branch,
            operation,
            side_effect,
            args,
            idempotency_key,
            four_eyes,
        )
    }

    /// Opens an approval task recording `requester_delegation` actor IDs for four-eyes enforcement (`INV-04`, `SEC-012`).
    ///
    /// # Errors
    ///
    /// Returns storage/validation errors mapped into [`GapError`].
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval_with_delegation(
        &self,
        tenant: &TenantScope,
        requester_id: &str,
        requester_delegation: &[String],
        target_branch: &str,
        operation: &str,
        side_effect: SideEffectLevel,
        args: &serde_json::Value,
        idempotency_key: &str,
        four_eyes: bool,
    ) -> GapResult<PendingApproval> {
        self.request_approval_with_bound_steps_and_delegation(
            tenant,
            requester_id,
            requester_delegation,
            target_branch,
            operation,
            side_effect,
            args,
            idempotency_key,
            four_eyes,
            Vec::new(),
        )
    }

    /// Opens an approval task in `SUBMITTED -> WORKING -> INPUT_REQUIRED`, disclosing both
    /// the primary static mutation and any bound-variable pipeline mutation steps in the
    /// deterministic approval summary (`FLOW-008`, `FLOW-011`, `RUN-071`, `SEC-085`).
    ///
    /// # Errors
    ///
    /// Returns storage/validation errors mapped into [`GapError`].
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval_with_bound_steps(
        &self,
        tenant: &TenantScope,
        requester_id: &str,
        target_branch: &str,
        operation: &str,
        side_effect: SideEffectLevel,
        args: &serde_json::Value,
        idempotency_key: &str,
        four_eyes: bool,
        bound_steps: Vec<PendingBoundStep>,
    ) -> GapResult<PendingApproval> {
        self.request_approval_with_bound_steps_and_delegation(
            tenant,
            requester_id,
            &[],
            target_branch,
            operation,
            side_effect,
            args,
            idempotency_key,
            four_eyes,
            bound_steps,
        )
    }

    /// Opens an approval task with bound-variable step disclosures and explicit requester delegation
    /// actor IDs for four-eyes enforcement (`FLOW-008`, `FLOW-011`, `RUN-071`, `SEC-012`, `INV-04`).
    ///
    /// # Errors
    ///
    /// Returns storage/validation errors mapped into [`GapError`].
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval_with_bound_steps_and_delegation(
        &self,
        tenant: &TenantScope,
        requester_id: &str,
        requester_delegation: &[String],
        target_branch: &str,
        operation: &str,
        side_effect: SideEffectLevel,
        args: &serde_json::Value,
        idempotency_key: &str,
        four_eyes: bool,
        bound_steps: Vec<PendingBoundStep>,
    ) -> GapResult<PendingApproval> {
        let now = self.clock.now_timestamp();
        let expires_at = Timestamp::from_unix_millis(now.unix_millis().saturating_add(self.ttl_ms))
            .map_err(|_| GapError::new(ErrorCode::ValidationError, "approval expiry overflow"))?;
        let args_hash = canonical_args_hash(operation, args);
        let args_hash_hex = hex_encode(&args_hash);
        let mut summary =
            deterministic_approval_summary(operation, target_branch, side_effect, args);
        if !bound_steps.is_empty() {
            let mut parts = Vec::with_capacity(bound_steps.len());
            for bs in &bound_steps {
                let se_label = match bs.side_effect {
                    SideEffectLevel::None => "NONE",
                    SideEffectLevel::Reversible => "REVERSIBLE",
                    SideEffectLevel::Irreversible => "IRREVERSIBLE",
                    SideEffectLevel::Unknown => "UNKNOWN",
                };
                parts.push(format!(
                    "step `{}` `{}` on branch `{}` (sideEffect={se_label}, idempotencyKey=`{}`): template={}",
                    bs.step_id,
                    bs.operation,
                    bs.target_branch,
                    bs.idempotency_key,
                    bs.redacted_template
                ));
            }
            summary.push_str("; bound_steps=[");
            summary.push_str(&parts.join(", "));
            summary.push(']');
        }
        let effective_four_eyes = four_eyes || bound_steps.iter().any(|b| b.four_eyes);
        let approval_id = ApprovalId::new_v7();
        let task_id = TaskId::new_v7();

        let pending = PendingApproval {
            approval_id,
            task_id,
            requester_id: requester_id.to_owned(),
            requester_delegation: requester_delegation.to_vec(),
            operation: operation.to_owned(),
            args_hash_hex,
            idempotency_key: idempotency_key.to_owned(),
            summary,
            side_effect,
            four_eyes: effective_four_eyes,
            bound_steps,
            created_at: now,
            expires_at,
            rejected_reason: None,
        };
        let payload_json = serde_json::to_string(&pending).map_err(|err| {
            GapError::new(
                ErrorCode::Internal,
                format!("failed to serialize pending approval: {err}"),
            )
        })?;

        let initial_record = TaskRecord {
            task_id,
            status: TaskStatus::Submitted,
            payload_json: payload_json.clone(),
            lease_owner: None,
            lease_expires_at: None,
            updated_at: now,
        };
        let initial_event = TaskEventRecord {
            task_id,
            seq: 1,
            status: TaskStatus::Submitted,
            payload_json: "{\"phase\":\"submitted\"}".to_owned(),
            emitted_at: now,
        };
        self.store
            .put_task(tenant, &initial_record, &initial_event)
            .map_err(|e| e.into_gap_error("approval-put"))?;

        self.store
            .transition_task(
                tenant,
                &TaskTransitionRequest {
                    task_id,
                    to_status: TaskStatus::Working,
                    payload_json: None,
                    lease_owner: Some(Some("approval-gate".to_owned())),
                    lease_expires_at: Some(Some(expires_at)),
                    event_payload_json: "{\"phase\":\"evaluating_approval\"}".to_owned(),
                    now,
                },
            )
            .map_err(|e| e.into_gap_error("approval-working"))?;

        self.store
            .transition_task(
                tenant,
                &TaskTransitionRequest {
                    task_id,
                    to_status: TaskStatus::InputRequired,
                    payload_json: Some(payload_json),
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json: serde_json::json!({
                        "phase": "input_required",
                        "approvalId": pending.approval_id.to_string(),
                        "expiresAt": pending.expires_at.to_string(),
                    })
                    .to_string(),
                    now,
                },
            )
            .map_err(|e| e.into_gap_error("approval-input-required"))?;

        Ok(pending)
    }

    /// Resolves a pending approval task with four-eyes and expiry enforcement (`RUN-071`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] when missing, [`ErrorCode::TaskInvalidState`] if not in
    /// `INPUT_REQUIRED`, or [`ErrorCode::Forbidden`] when `four_eyes` self-approval is attempted.
    pub fn decide_approval(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        approver_id: &str,
        approve: bool,
        rejection_reason: Option<&str>,
    ) -> GapResult<ApprovalDecisionOutcome> {
        self.decide_approval_with_actors(
            tenant,
            task_id,
            approver_id,
            &[],
            approve,
            rejection_reason,
        )
    }

    /// Resolves a pending approval task enforcing four-eyes across both requester and approver
    /// delegation actor lists (`RUN-071`, `RUN-085`, `SEC-012`, `INV-04`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] when missing, [`ErrorCode::TaskInvalidState`] if not in
    /// `INPUT_REQUIRED`, or [`ErrorCode::Forbidden`] when `four_eyes` self-approval across actors/delegators is attempted.
    pub fn decide_approval_with_actors(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        approver_id: &str,
        approver_delegation: &[&str],
        approve: bool,
        rejection_reason: Option<&str>,
    ) -> GapResult<ApprovalDecisionOutcome> {
        let now = self.clock.now_timestamp();
        let record = self
            .store
            .get_task(tenant, task_id)
            .map_err(|e| e.into_gap_error("approval-get"))?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "approval task not found"))?;

        if record.status != TaskStatus::InputRequired {
            return Err(GapError::new(
                ErrorCode::TaskInvalidState,
                "task is not awaiting approval input",
            ));
        }

        let (pending, mut task_payload): (PendingApproval, Option<crate::tasks::TaskStatePayload>) =
            if let Ok(p) = serde_json::from_str::<PendingApproval>(&record.payload_json) {
                (p, None)
            } else if let Ok(tp) =
                serde_json::from_str::<crate::tasks::TaskStatePayload>(&record.payload_json)
            {
                let Some(p) = tp.pending_approval_detail.clone() else {
                    return Err(GapError::new(
                        ErrorCode::TaskInvalidState,
                        "task is not awaiting approval input",
                    ));
                };
                (p, Some(tp))
            } else {
                return Err(GapError::new(
                    ErrorCode::Internal,
                    "corrupt pending approval task payload",
                ));
            };

        if now >= pending.expires_at {
            let expired_reason = "approval_expired".to_owned();
            let updated_payload_json = if let Some(ref mut tp) = task_payload {
                tp.pending_approval = None;
                tp.pending_approval_detail = None;
                tp.pending_approval_step_id = None;
                for s in &mut tp.steps {
                    if s.state == TaskStatus::InputRequired {
                        s.state = TaskStatus::Rejected;
                        s.error = Some(crate::tasks::TaskErrorView {
                            code: "GAP_FORBIDDEN".to_owned(),
                            message: "approval expired".to_owned(),
                            retryable: false,
                            reason: Some(expired_reason.clone()),
                        });
                    }
                }
                tp.error = Some(crate::tasks::TaskErrorView {
                    code: "GAP_FORBIDDEN".to_owned(),
                    message: "approval expired".to_owned(),
                    retryable: false,
                    reason: Some(expired_reason.clone()),
                });
                tp.last_seq = tp.last_seq.saturating_add(1);
                serde_json::to_string(tp).ok()
            } else {
                None
            };
            let (rejected, _) = self
                .store
                .transition_task(
                    tenant,
                    &TaskTransitionRequest {
                        task_id,
                        to_status: TaskStatus::Rejected,
                        payload_json: updated_payload_json,
                        lease_owner: Some(None),
                        lease_expires_at: Some(None),
                        event_payload_json: serde_json::json!({
                            "phase": "rejected",
                            "reason": expired_reason,
                        })
                        .to_string(),
                        now,
                    },
                )
                .map_err(|e| e.into_gap_error("approval-expire"))?;
            return Ok(ApprovalDecisionOutcome::Rejected {
                task: rejected,
                reason: "approval_expired".to_owned(),
            });
        }

        if pending.four_eyes
            && actors_overlap(
                &pending.requester_id,
                &pending.requester_delegation,
                approver_id,
                approver_delegation,
            )
        {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "four-eyes policy prohibits self-approval by requester",
            ));
        }

        if !approve {
            let reason = rejection_reason.unwrap_or("denied_by_reviewer").to_owned();
            let updated_payload_json = if let Some(ref mut tp) = task_payload {
                tp.pending_approval = None;
                tp.pending_approval_detail = None;
                tp.pending_approval_step_id = None;
                for s in &mut tp.steps {
                    if s.state == TaskStatus::InputRequired {
                        s.state = TaskStatus::Rejected;
                        s.error = Some(crate::tasks::TaskErrorView {
                            code: "GAP_FORBIDDEN".to_owned(),
                            message: reason.clone(),
                            retryable: false,
                            reason: Some("approval_rejected".to_owned()),
                        });
                    }
                }
                tp.error = Some(crate::tasks::TaskErrorView {
                    code: "GAP_FORBIDDEN".to_owned(),
                    message: reason.clone(),
                    retryable: false,
                    reason: Some("approval_rejected".to_owned()),
                });
                tp.last_seq = tp.last_seq.saturating_add(1);
                serde_json::to_string(tp).ok()
            } else {
                let mut rejected_pending = pending;
                rejected_pending.rejected_reason = Some(reason.clone());
                serde_json::to_string(&rejected_pending).ok()
            };
            let (rejected, _) = self
                .store
                .transition_task(
                    tenant,
                    &TaskTransitionRequest {
                        task_id,
                        to_status: TaskStatus::Rejected,
                        payload_json: updated_payload_json,
                        lease_owner: Some(None),
                        lease_expires_at: Some(None),
                        event_payload_json: serde_json::json!({
                            "phase": "rejected",
                            "reason": reason,
                            "decidedBy": approver_id,
                        })
                        .to_string(),
                        now,
                    },
                )
                .map_err(|e| e.into_gap_error("approval-reject"))?;
            return Ok(ApprovalDecisionOutcome::Rejected {
                task: rejected,
                reason,
            });
        }

        let args_hash_bytes = gap_sec::crypto::hex_decode(&pending.args_hash_hex)?;
        let args_hash: [u8; 32] = args_hash_bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::Internal,
                "stored approval args_hash has wrong width",
            )
        })?;
        let approval_id_str = pending.approval_id.to_string();
        let target_branch = pending
            .operation
            .split_once('.')
            .map_or(pending.operation.as_str(), |(b, _)| b);
        let proof = sign_approval_proof_v2(
            &self.signing_key,
            tenant.tenant().as_str(),
            target_branch,
            &approval_id_str,
            approver_id,
            now,
            &pending.operation,
            args_hash,
            &pending.idempotency_key,
        )?;

        let (updated_payload_json, lease_owner, lease_expires_at) =
            if let Some(ref mut tp) = task_payload {
                tp.pending_approval = None;
                tp.pending_approval_detail = None;
                tp.last_seq = tp.last_seq.saturating_add(1);
                (serde_json::to_string(tp).ok(), Some(None), Some(None))
            } else {
                (
                    None,
                    Some(Some("mutation-pipeline".to_owned())),
                    Some(Some(pending.expires_at)),
                )
            };
        let (working, _) = self
            .store
            .transition_task(
                tenant,
                &TaskTransitionRequest {
                    task_id,
                    to_status: TaskStatus::Working,
                    payload_json: updated_payload_json,
                    lease_owner,
                    lease_expires_at,
                    event_payload_json: serde_json::json!({
                        "phase": "approved",
                        "approvalId": approval_id_str,
                        "decidedBy": approver_id,
                    })
                    .to_string(),
                    now,
                },
            )
            .map_err(|e| e.into_gap_error("approval-resume"))?;

        Ok(ApprovalDecisionOutcome::Approved {
            task: working,
            proof,
        })
    }

    /// Validates an approval rejection (`INPUT_REQUIRED`, expiry, `four_eyes`) before saga rollback
    /// runs so compensation failures can still transition the task to `FAILED` (`FLOW-011`, `RUN-074`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`], [`ErrorCode::TaskInvalidState`], [`ErrorCode::Forbidden`],
    /// or [`ErrorCode::Internal`] on invalid state/four-eyes/store failure.
    pub fn prepare_rejection(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        approver_id: &str,
        rejection_reason: Option<&str>,
    ) -> GapResult<ApprovalRejectionPrep> {
        self.prepare_rejection_with_actors(tenant, task_id, approver_id, &[], rejection_reason)
    }

    /// Validates an approval rejection enforcing four-eyes across both requester and approver
    /// delegation actor lists (`FLOW-011`, `RUN-074`, `SEC-012`, `INV-04`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`], [`ErrorCode::TaskInvalidState`], [`ErrorCode::Forbidden`],
    /// or [`ErrorCode::Internal`] on invalid state/four-eyes/store failure.
    pub fn prepare_rejection_with_actors(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        approver_id: &str,
        approver_delegation: &[&str],
        rejection_reason: Option<&str>,
    ) -> GapResult<ApprovalRejectionPrep> {
        let now = self.clock.now_timestamp();
        let record = self
            .store
            .get_task(tenant, task_id)
            .map_err(|e| e.into_gap_error("approval-get"))?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "approval task not found"))?;

        if record.status != TaskStatus::InputRequired {
            return Err(GapError::new(
                ErrorCode::TaskInvalidState,
                "task is not awaiting approval input",
            ));
        }

        let pending: PendingApproval =
            if let Ok(p) = serde_json::from_str::<PendingApproval>(&record.payload_json) {
                p
            } else if let Ok(tp) =
                serde_json::from_str::<crate::tasks::TaskStatePayload>(&record.payload_json)
            {
                let Some(p) = tp.pending_approval_detail else {
                    return Err(GapError::new(
                        ErrorCode::TaskInvalidState,
                        "task is not awaiting approval input",
                    ));
                };
                p
            } else {
                return Err(GapError::new(
                    ErrorCode::Internal,
                    "corrupt pending approval task payload",
                ));
            };

        if now >= pending.expires_at {
            return Ok(ApprovalRejectionPrep::Expired { task: record });
        }

        if pending.four_eyes
            && actors_overlap(
                &pending.requester_id,
                &pending.requester_delegation,
                approver_id,
                approver_delegation,
            )
        {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "four-eyes policy prohibits self-approval by requester",
            ));
        }

        let reason = rejection_reason.unwrap_or("denied_by_reviewer").to_owned();
        Ok(ApprovalRejectionPrep::Ready {
            task: record,
            reason,
        })
    }

    /// Checks whether an `INPUT_REQUIRED` approval task has already expired without transitioning
    /// it yet, allowing callers to execute saga compensation before calling
    /// [`ApprovalGate::finalize_rejection`] (`FLOW-011`, `RUN-085`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`] or [`ErrorCode::Internal`] on lookup/decode failure.
    pub fn prepare_if_expired(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
    ) -> GapResult<Option<TaskRecord>> {
        let now = self.clock.now_timestamp();
        let record = self
            .store
            .get_task(tenant, task_id)
            .map_err(|e| e.into_gap_error("approval-get"))?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "approval task not found"))?;
        if record.status != TaskStatus::InputRequired {
            return Ok(None);
        }
        let pending: PendingApproval =
            if let Ok(p) = serde_json::from_str::<PendingApproval>(&record.payload_json) {
                p
            } else if let Ok(tp) =
                serde_json::from_str::<crate::tasks::TaskStatePayload>(&record.payload_json)
            {
                let Some(p) = tp.pending_approval_detail else {
                    return Ok(None);
                };
                p
            } else {
                return Ok(None);
            };
        if now >= pending.expires_at {
            Ok(Some(record))
        } else {
            Ok(None)
        }
    }

    /// Finalizes a prepared approval rejection into either `TaskStatus::Rejected` or
    /// `TaskStatus::Failed` (when saga compensation failed / needs manual intervention)
    /// (`FLOW-011`, `RUN-074`, `RUN-084`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TaskNotFound`], [`ErrorCode::TaskInvalidState`], or [`ErrorCode::Internal`].
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_rejection(
        &self,
        tenant: &TenantScope,
        task_id: TaskId,
        approver_id: &str,
        reason: &str,
        saga_comp_err: Option<&str>,
        override_payload: Option<crate::tasks::TaskStatePayload>,
    ) -> GapResult<TaskRecord> {
        let now = self.clock.now_timestamp();
        let record = self
            .store
            .get_task(tenant, task_id)
            .map_err(|e| e.into_gap_error("approval-get"))?
            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "approval task not found"))?;

        let to_status = if saga_comp_err.is_some() {
            TaskStatus::Failed
        } else {
            TaskStatus::Rejected
        };
        let is_expired = reason == "approval_expired";
        let err_message = if is_expired {
            "approval expired".to_owned()
        } else {
            reason.to_owned()
        };
        let err_reason = if is_expired {
            "approval_expired".to_owned()
        } else {
            "approval_rejected".to_owned()
        };

        let updated_payload_json = if let Some(mut tp) = override_payload {
            tp.pending_approval = None;
            tp.pending_approval_detail = None;
            tp.pending_approval_step_id = None;
            tp.error = Some(if let Some(cerr) = saga_comp_err {
                crate::tasks::TaskErrorView {
                    code: ErrorCode::BranchError.as_str().to_owned(),
                    message: cerr.to_owned(),
                    retryable: false,
                    reason: Some("needs_manual_intervention".to_owned()),
                }
            } else {
                crate::tasks::TaskErrorView {
                    code: "GAP_FORBIDDEN".to_owned(),
                    message: err_message,
                    retryable: false,
                    reason: Some(err_reason),
                }
            });
            tp.last_seq = tp.last_seq.saturating_add(1);
            serde_json::to_string(&tp).ok()
        } else if let Ok(mut tp) =
            serde_json::from_str::<crate::tasks::TaskStatePayload>(&record.payload_json)
        {
            tp.pending_approval = None;
            tp.pending_approval_detail = None;
            tp.pending_approval_step_id = None;
            for s in &mut tp.steps {
                if s.state == TaskStatus::InputRequired {
                    s.state = to_status;
                    s.error = Some(if let Some(cerr) = saga_comp_err {
                        crate::tasks::TaskErrorView {
                            code: ErrorCode::BranchError.as_str().to_owned(),
                            message: cerr.to_owned(),
                            retryable: false,
                            reason: Some("needs_manual_intervention".to_owned()),
                        }
                    } else {
                        crate::tasks::TaskErrorView {
                            code: "GAP_FORBIDDEN".to_owned(),
                            message: err_message.clone(),
                            retryable: false,
                            reason: Some(err_reason.clone()),
                        }
                    });
                }
            }
            tp.error = Some(if let Some(cerr) = saga_comp_err {
                crate::tasks::TaskErrorView {
                    code: ErrorCode::BranchError.as_str().to_owned(),
                    message: cerr.to_owned(),
                    retryable: false,
                    reason: Some("needs_manual_intervention".to_owned()),
                }
            } else {
                crate::tasks::TaskErrorView {
                    code: "GAP_FORBIDDEN".to_owned(),
                    message: err_message,
                    retryable: false,
                    reason: Some(err_reason),
                }
            });
            tp.last_seq = tp.last_seq.saturating_add(1);
            serde_json::to_string(&tp).ok()
        } else if let Ok(mut pending) =
            serde_json::from_str::<PendingApproval>(&record.payload_json)
        {
            pending.rejected_reason = if is_expired {
                None
            } else {
                Some(reason.to_owned())
            };
            serde_json::to_string(&pending).ok()
        } else {
            None
        };

        let event_payload_json = if let Some(cerr) = saga_comp_err {
            serde_json::json!({
                "phase": "failed",
                "reason": "needs_manual_intervention",
                "message": cerr,
                "rejectionReason": reason,
                "decidedBy": approver_id,
            })
            .to_string()
        } else {
            serde_json::json!({
                "phase": "rejected",
                "reason": reason,
                "decidedBy": approver_id,
            })
            .to_string()
        };

        let (final_rec, _) = self
            .store
            .transition_task(
                tenant,
                &TaskTransitionRequest {
                    task_id,
                    to_status,
                    payload_json: updated_payload_json,
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json,
                    now,
                },
            )
            .map_err(|e| e.into_gap_error("approval-reject"))?;
        Ok(final_rec)
    }

    /// Extracts authorized [`BoundStepApprovalGrant`] entries from an approved pipeline
    /// [`TaskRecord`] and its primary [`ApprovalProof`], verifying `approval_id`, timestamp,
    /// and `four_eyes` (`FLOW-008`, `FLOW-011`, `NGC-032`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if the task payload cannot be decoded, or
    /// [`ErrorCode::Forbidden`] if `approval_id` mismatches, `decided_at` is missing, or
    /// `four_eyes` self-approval is violated.
    pub fn bound_step_grants_for_approval(
        &self,
        task: &TaskRecord,
        proof: &ApprovalProof,
    ) -> GapResult<Vec<BoundStepApprovalGrant>> {
        let pending: PendingApproval = serde_json::from_str(&task.payload_json).map_err(|_| {
            GapError::new(ErrorCode::Internal, "corrupt pending approval task payload")
        })?;
        let expected_id = pending.approval_id.to_string();
        if proof.approval_id != expected_id {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "approval proof id does not match pending task",
            ));
        }
        if pending.bound_steps.is_empty() {
            return Ok(Vec::new());
        }
        let decided_at = proof
            .decided_at
            .as_ref()
            .and_then(|ts| {
                let nanos = i128::from(ts.seconds) * 1_000_000_000 + i128::from(ts.nanos);
                Timestamp::from_unix_nanos(nanos).ok()
            })
            .ok_or_else(|| {
                GapError::new(ErrorCode::Forbidden, "approval proof missing timestamp")
            })?;
        let mut grants = Vec::with_capacity(pending.bound_steps.len());
        for bs in &pending.bound_steps {
            let require_four_eyes = pending.four_eyes || bs.four_eyes;
            if require_four_eyes
                && (proof.decided_by == pending.requester_id
                    || pending
                        .requester_delegation
                        .iter()
                        .any(|d| d == &proof.decided_by))
            {
                return Err(GapError::new(
                    ErrorCode::Forbidden,
                    "four-eyes policy prohibits self-approval by requester",
                ));
            }
            grants.push(BoundStepApprovalGrant {
                approval_id: expected_id.clone(),
                requester_id: pending.requester_id.clone(),
                requester_delegation: pending.requester_delegation.clone(),
                decided_by: proof.decided_by.clone(),
                decided_at,
                step_id: bs.step_id.clone(),
                operation: bs.operation.clone(),
                idempotency_key: bs.idempotency_key.clone(),
                four_eyes: require_four_eyes,
                expires_at: pending.expires_at,
            });
        }
        Ok(grants)
    }

    /// Mints a step-specific [`ApprovalProof`] bound to `(operation, canonical_args_hash, idempotency_key)`
    /// for a bound-variable mutation step authorized by `grant` (`FLOW-008`, `FLOW-011`, `NGC-032`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Forbidden`] if the grant is expired, mismatches `(operation, idempotency_key)`,
    /// or violates `four_eyes`.
    pub fn mint_bound_step_proof(
        &self,
        grant: &BoundStepApprovalGrant,
        requester_id: &str,
        operation: &str,
        resolved_args: &serde_json::Value,
        idempotency_key: &str,
        require_four_eyes: bool,
    ) -> GapResult<ApprovalProof> {
        let now = self.clock.now_timestamp();
        if now >= grant.expires_at {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "bound step approval grant has expired",
            ));
        }
        if grant.operation != operation || grant.idempotency_key != idempotency_key {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "bound step approval grant does not match operation or idempotency key",
            ));
        }
        if (require_four_eyes || grant.four_eyes)
            && (grant.decided_by == requester_id
                || grant.decided_by == grant.requester_id
                || grant
                    .requester_delegation
                    .iter()
                    .any(|d| d == &grant.decided_by))
        {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "four-eyes policy prohibits self-approval",
            ));
        }
        let args_hash = canonical_args_hash(operation, resolved_args);
        sign_approval_proof(
            &self.signing_key,
            &grant.approval_id,
            &grant.decided_by,
            grant.decided_at,
            operation,
            args_hash,
            idempotency_key,
        )
    }

    /// Mints a tenant- and branch-bound `gap-approval-v2` step [`ApprovalProof`] for `grant`
    /// (`FLOW-008`, `FLOW-011`, `NGC-032`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Forbidden`] if the grant is expired, mismatches `(operation, idempotency_key)`,
    /// or violates `four_eyes`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_bound_step_proof_for_tenant(
        &self,
        grant: &BoundStepApprovalGrant,
        tenant_id: &str,
        target_branch: &str,
        requester_id: &str,
        operation: &str,
        resolved_args: &serde_json::Value,
        idempotency_key: &str,
        require_four_eyes: bool,
    ) -> GapResult<ApprovalProof> {
        let now = self.clock.now_timestamp();
        if now >= grant.expires_at {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "bound step approval grant has expired",
            ));
        }
        if grant.operation != operation || grant.idempotency_key != idempotency_key {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "bound step approval grant does not match operation or idempotency key",
            ));
        }
        if (require_four_eyes || grant.four_eyes)
            && (grant.decided_by == requester_id
                || grant.decided_by == grant.requester_id
                || grant
                    .requester_delegation
                    .iter()
                    .any(|d| d == &grant.decided_by))
        {
            return Err(GapError::new(
                ErrorCode::Forbidden,
                "four-eyes policy prohibits self-approval",
            ));
        }
        let args_hash = canonical_args_hash(operation, resolved_args);
        let step_approval_id = format!("{}:step:{}", grant.approval_id, grant.step_id);
        sign_approval_proof_v2(
            &self.signing_key,
            tenant_id,
            target_branch,
            &step_approval_id,
            &grant.decided_by,
            grant.decided_at,
            operation,
            args_hash,
            idempotency_key,
        )
    }
}

fn actors_overlap(
    requester_id: &str,
    requester_delegation: &[String],
    approver_id: &str,
    approver_delegation: &[&str],
) -> bool {
    let approver_matches = |target: &str| -> bool {
        !target.is_empty() && (approver_id == target || approver_delegation.contains(&target))
    };
    approver_matches(requester_id)
        || requester_delegation
            .iter()
            .any(|d| approver_matches(d.as_str()))
}

/// Bounds a derived idempotency key (`base:suffix`) to `MAX_IDEMPOTENCY_KEY_BYTES` (256),
/// preserving `{base}:{suffix}` verbatim when within bounds and falling back to a
/// deterministic BLAKE3 digest (`idk:<64-hex>`) when longer (`RUN-072`, `FLOW-011`).
#[must_use]
pub fn bound_idempotency_key(base: &str, suffix: &str) -> String {
    let candidate = if suffix.is_empty() {
        base.to_owned()
    } else {
        format!("{base}:{suffix}")
    };
    if candidate.len() <= gap_store::idempotency::MAX_IDEMPOTENCY_KEY_BYTES {
        return candidate;
    }
    let mut preimage = Vec::with_capacity(base.len() + suffix.len() + 14);
    preimage.extend_from_slice(b"gap.idem.v1\0");
    preimage.extend_from_slice(base.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(suffix.as_bytes());
    let hex = hex_encode(&blake3_hash(&preimage));
    format!("idk:{hex}")
}
