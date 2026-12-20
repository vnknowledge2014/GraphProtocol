//! Inbound `NgcPeerService` core implementing [`Connector`] for multi-node supergraph
//! federation (`FED-002`, `FED-005`, `FED-007`..`FED-009`, `FED-011`, `FED-012`, `INV-01`,
//! `INV-08`, `INV-09`, `INV-20`, `SEC-011`, `SEC-023`).
//!
//! Sits in Layer `L2` (`gap-ngc-sdk`) using `gap-core` (`L0`) and `gap-proto` (`L1`) types over
//! explicit boundary traits ([`PeerIdentityVerifier`], [`PeerPolicyAuthorizer`],
//! [`NgcPeerBackend`], [`PeerReceiptHook`]) so `gap-server` / `gap-transport` can wire Plane 1
//! (`AuthzLayer` -> `PlanLayer` -> `ExecLayer`, Cedar, mTLS, `ExecutionReceipt`) in `M6` without
//! violating crate layering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use futures_util::StreamExt as _;
use futures_util::future::BoxFuture;
use gap_core::config::{FederationConfig, LimitsConfig};
use gap_core::context::DEFAULT_MAX_HOPS;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_proto::ngc::v1::{
    CallContext, CancelTaskRequest, DescribeRequest, DescribeResponse, Event, ExplainResponse,
    GetTaskRequest, HealthRequest, HealthResponse, MutateRequest, MutateResponse, Principal,
    QueryRequest, QueryResponse, SketchRequest, SketchResponse, StartTaskRequest, SubscribeRequest,
    TaskStatus, WatchTaskRequest,
};
use gap_sec::crypto::{Blake3Hasher, ct_eq, hex_encode, sha256};
use gap_sec::vault::contains_builtin_secret_pattern;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::connector::{BoxStream, CallScope, Connector, NgcResult, is_sensitive_metadata_key};
use crate::core::{ServerConfig, ServerCore};
use crate::error::{
    MAX_PROTO_STRUCT_DEPTH, drift_error, forbidden_error, hop_limit_error, loop_detected_error,
    prost_struct_to_json_map_strict,
};
use crate::foreach::{ForeachConfig, SlotRows, foreach};
use crate::grpc::GrpcService;
use crate::http::router as http_router_from_core;

/// Default maximum hops permitted by `INV-20` (`4`).
pub const DEFAULT_PEER_MAX_HOPS: u8 = DEFAULT_MAX_HOPS;

/// Hard upper bound on `max_hops` (`16`, aligned with `FederationConfig::validate`).
pub const MAX_PEER_ALLOWED_HOPS: u8 = 16;

/// Default maximum `SketchRequest.sample_size` (`100_000`, `NGC-050`).
pub const DEFAULT_MAX_SKETCH_SAMPLE_SIZE: u32 = 100_000;

/// Default `foreach` batch size cap for inbound peer queries (`FED-007`).
pub const DEFAULT_PEER_MAX_BATCH_SIZE: usize = 100;

/// Default `foreach` concurrency cap for inbound peer queries (`FED-007`).
pub const DEFAULT_PEER_MAX_IN_FLIGHT: usize = 64;

/// Default maximum rows per `RowSetChunk` (`256`, `NGC-020`).
pub const DEFAULT_PEER_MAX_ROWS_PER_CHUNK: usize = 256;

/// Bounded stream buffering cap for `Query` receipt hashing (`FED-011`, `INV-11`).
pub const MAX_RECEIPT_QUERY_ITEMS: usize = 65_536;

/// Bounded byte cap for `Query` receipt hashing (`16 MiB`, `FED-011`, `INV-11`).
pub const MAX_RECEIPT_QUERY_BYTES: usize = 16 * 1024 * 1024;

/// `OperationDescriptor.annotations` key & special operation name advertising single-hop
/// selection coalescing (`FED-012`).
pub const ANN_PEER_SUBGRAPH_QUERY: &str = "gap.peer.subgraph_query";

/// Metadata / extension header conveying a compact peer receipt (`FED-011`).
///
/// Transport layers (`gap-transport` / `gap-server`, wired in `WP-M8-10`) attach serialized
/// [`GapPeerReceipt`] JSON to outbound response headers/trailers under this key when
/// [`HDR_REQUEST_PEER_RECEIPT`] was requested.
pub const HDR_PEER_RECEIPT: &str = "x-gap-peer-receipt";

/// Metadata header conveying the caller's pinned `desc_hash` for `INV-08` drift detection.
pub const HDR_PINNED_DESC_HASH: &str = "x-gap-desc-hash";

/// Metadata header conveying Rule-of-Two cross-node taint escalation (`FED-010`, `FED-011`).
pub const HDR_TAINTED_DATAFLOW: &str = "x-gap-tainted-dataflow";

/// Metadata header conveying Cedar `EmbeddingSpace` constraint propagation (`FED-011`).
pub const HDR_EMBEDDING_SPACE: &str = "x-gap-embedding-space";

/// Metadata header opting into `GapPeerReceipt` emission (`FED-011`).
pub const HDR_REQUEST_PEER_RECEIPT: &str = "x-gap-execution-receipt";

tokio::task_local! {
    static PEER_TLS_EVIDENCE: Option<PeerTlsEvidence>;
    static PEER_RECEIPT_CAPTURE: Arc<Mutex<Option<GapPeerReceipt>>>;
    static OUTBOUND_PEER_RECEIPTS: PeerReceiptCollector;
}

/// Request-scoped collector capturing [`GapPeerReceipt`] headers returned by downstream peers (`FED-011`).
#[derive(Debug, Default, Clone)]
pub struct PeerReceiptCollector {
    receipts: Arc<Mutex<Vec<GapPeerReceipt>>>,
}

impl PeerReceiptCollector {
    /// Creates an empty collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a captured [`GapPeerReceipt`].
    pub fn push(&self, receipt: GapPeerReceipt) {
        if let Ok(mut guard) = self.receipts.lock() {
            guard.push(receipt);
        }
    }

    /// Drains all collected receipts in capture order.
    #[must_use]
    pub fn drain(&self) -> Vec<GapPeerReceipt> {
        self.receipts
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }
}

/// Runs `fut` with a scoped inbound [`GapPeerReceipt`] capture slot (`FED-011`).
pub async fn scope_peer_receipt_capture<F>(
    slot: Arc<Mutex<Option<GapPeerReceipt>>>,
    fut: F,
) -> F::Output
where
    F: Future,
{
    PEER_RECEIPT_CAPTURE.scope(slot, fut).await
}

/// Records an inbound [`GapPeerReceipt`] into the active capture slot, if scoped.
pub fn capture_outbound_peer_receipt(receipt: &GapPeerReceipt) {
    let _ = PEER_RECEIPT_CAPTURE.try_with(|slot| {
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(receipt.clone());
        }
    });
}

/// Runs `fut` with a scoped [`PeerReceiptCollector`] so downstream peer calls record captured
/// receipts without modifying [`CallScope`] (`FED-011`).
pub async fn scope_peer_receipt_collection<F>(collector: PeerReceiptCollector, fut: F) -> F::Output
where
    F: Future,
{
    OUTBOUND_PEER_RECEIPTS.scope(collector, fut).await
}

/// Returns `true` when an outer gateway request has scoped peer-receipt collection (`FED-011`).
#[must_use]
pub fn is_peer_receipt_collection_active() -> bool {
    OUTBOUND_PEER_RECEIPTS.try_with(|_| ()).is_ok()
}

/// Records a captured [`GapPeerReceipt`] into the active [`PeerReceiptCollector`], if scoped.
pub fn record_collected_peer_receipt(receipt: GapPeerReceipt) {
    let _ = OUTBOUND_PEER_RECEIPTS.try_with(|collector| {
        collector.push(receipt);
    });
}

/// Parses a serialized JSON [`GapPeerReceipt`] and records it into the active collector (`FED-011`).
pub fn record_collected_peer_receipt_json(raw: &str) {
    if let Ok(receipt) = serde_json::from_str::<GapPeerReceipt>(raw.trim()) {
        record_collected_peer_receipt(receipt);
    }
}

/// Runs `fut` with scoped [`PeerTlsEvidence`] without adding public fields to [`CallScope`].
pub async fn with_peer_tls_evidence<F>(evidence: Option<PeerTlsEvidence>, fut: F) -> F::Output
where
    F: Future,
{
    PEER_TLS_EVIDENCE.scope(evidence, fut).await
}

/// Returns the task-local [`PeerTlsEvidence`] bound by the TLS terminator, if present.
#[must_use]
pub fn current_peer_tls_evidence() -> Option<PeerTlsEvidence> {
    PEER_TLS_EVIDENCE.try_with(Clone::clone).ok().flatten()
}

/// Verified mTLS client certificate evidence extracted by the TLS terminator (`FED-008`, `SEC-001`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerTlsEvidence {
    /// `true` only when the peer client certificate chain verified against the configured trust CA.
    pub chain_verified: bool,
    /// Subject Alternative Name URIs (e.g. `spiffe://cluster.local/ns/gap/sa/agg`).
    pub san_uris: Vec<String>,
    /// Verified X.509 subject distinguished name, if present.
    pub subject_dn: Option<String>,
    /// Lowercase SHA-256 certificate thumbprint.
    pub sha256_thumbprint: Option<String>,
}

/// Configuration for [`NgcPeerService`] (`FED-002`, `FED-007`, `FED-009`, `FED-012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NgcPeerConfig {
    /// Fail-closed gate: `false` by default (`FED-002`); all RPCs return `PermissionDenied` when `false`.
    pub inbound_enabled: bool,
    /// Local GAP node identifier checked against `trace_path` and appended on forward (`INV-20`).
    pub node_id: String,
    /// Maximum federation hops (`1..=16`, default `4`, `FED-009`).
    pub max_hops: u8,
    /// Require verified mTLS client certificates (`true` by default, `FED-008`).
    pub require_client_cert: bool,
    /// Explicit opt-in for unit/dev tests without mTLS or bearer verification (`false` by default).
    pub allow_insecure_no_auth: bool,
    /// Maximum deduplicated variable sets per `foreach` upstream batch (`FED-007`).
    pub max_batch_size: usize,
    /// Maximum concurrent `foreach` batches (`FED-007`).
    pub max_in_flight: usize,
    /// Maximum rows packed per [`gap_proto::ngc::v1::RowSetChunk`].
    pub max_rows_per_chunk: usize,
    /// Maximum `SketchRequest.sample_size` (`1..=100_000`, `NGC-050`).
    pub max_sketch_sample_size: u32,
    /// Whether `gap.peer.subgraph_query` single-hop selection coalescing is enabled (`FED-012`).
    pub subgraph_query_enabled: bool,
    /// Optional expected `desc_hash` pins (`operation_name -> 64-hex BLAKE3`, `FED-005`, `INV-08`).
    pub pinned_desc_hashes: BTreeMap<String, String>,
}

impl Default for NgcPeerConfig {
    fn default() -> Self {
        Self {
            inbound_enabled: false,
            node_id: "gap-node".to_owned(),
            max_hops: DEFAULT_PEER_MAX_HOPS,
            require_client_cert: true,
            allow_insecure_no_auth: false,
            max_batch_size: DEFAULT_PEER_MAX_BATCH_SIZE,
            max_in_flight: DEFAULT_PEER_MAX_IN_FLIGHT,
            max_rows_per_chunk: DEFAULT_PEER_MAX_ROWS_PER_CHUNK,
            max_sketch_sample_size: DEFAULT_MAX_SKETCH_SAMPLE_SIZE,
            subgraph_query_enabled: true,
            pinned_desc_hashes: BTreeMap::new(),
        }
    }
}

impl NgcPeerConfig {
    /// Derives [`NgcPeerConfig`] from `gap-core` [`FederationConfig`] and [`LimitsConfig`].
    #[must_use]
    pub fn from_core(fed: &FederationConfig, limits: &LimitsConfig) -> Self {
        let max_batch = usize::try_from(limits.default_list_size.max(1)).unwrap_or(100);
        Self {
            inbound_enabled: fed.inbound_enabled,
            node_id: fed.node_id.clone(),
            max_hops: fed.max_hops,
            require_client_cert: fed.mtls.require_client_cert,
            allow_insecure_no_auth: false,
            max_batch_size: max_batch.max(1),
            max_in_flight: DEFAULT_PEER_MAX_IN_FLIGHT,
            max_rows_per_chunk: DEFAULT_PEER_MAX_ROWS_PER_CHUNK,
            max_sketch_sample_size: DEFAULT_MAX_SKETCH_SAMPLE_SIZE,
            subgraph_query_enabled: true,
            pinned_desc_hashes: BTreeMap::new(),
        }
    }

    /// Validates configuration invariants (`INV-20`, `FED-002`, `FED-007`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorCode::InvalidArgument`] if `node_id` is empty when `inbound_enabled`,
    /// `max_hops` is outside `1..=16`, or batch/concurrency bounds are zero.
    pub fn validate(&self) -> NgcResult<()> {
        if self.inbound_enabled && self.node_id.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "federation node_id must not be empty when inbound_enabled is true",
            ));
        }
        if self.allow_insecure_no_auth && self.require_client_cert {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "allow_insecure_no_auth cannot be enabled when require_client_cert is true",
            ));
        }
        if self.max_hops == 0 || self.max_hops > MAX_PEER_ALLOWED_HOPS {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "federation max_hops {} must be in 1..={MAX_PEER_ALLOWED_HOPS}",
                    self.max_hops
                ),
            ));
        }
        if self.max_batch_size == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "peer max_batch_size must be >= 1",
            ));
        }
        if self.max_in_flight == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "peer max_in_flight must be >= 1",
            ));
        }
        if self.max_rows_per_chunk == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "peer max_rows_per_chunk must be >= 1",
            ));
        }
        if self.max_sketch_sample_size == 0
            || self.max_sketch_sample_size > DEFAULT_MAX_SKETCH_SAMPLE_SIZE
        {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "peer max_sketch_sample_size {} must be in 1..={DEFAULT_MAX_SKETCH_SAMPLE_SIZE}",
                    self.max_sketch_sample_size
                ),
            ));
        }
        Ok(())
    }
}

/// Authentication input supplied to [`PeerIdentityVerifier`] (`FED-008`, `SEC-001`, `SEC-011`).
#[derive(Debug, Clone)]
pub struct PeerAuthInput<'a> {
    /// Verified mTLS evidence from the TLS terminator (if any).
    pub tls_evidence: Option<&'a PeerTlsEvidence>,
    /// Extracted bearer token from `authorization` metadata, solely for verification (never forwarded).
    pub bearer_token: Option<&'a str>,
    /// Tenant identifier claimed on `CallContext` / `CallScope`.
    pub claimed_tenant_id: &'a str,
    /// Untrusted `CallContext.principal` metadata for cross-checking against verified token claims.
    pub claimed_principal: Option<&'a Principal>,
    /// Non-credential request metadata.
    pub metadata: &'a BTreeMap<String, String>,
}

/// Authenticated peer caller identity returned by [`PeerIdentityVerifier`] (`FED-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    /// Verified subject identifier (SPIFFE URI or exchanged token `sub`).
    pub subject: String,
    /// Verified tenant identifier bound to this credential (`INV-09`).
    pub tenant_id: String,
    /// Verified SPIFFE SAN URI if mTLS presented one (`SEC-001`).
    pub spiffe_id: Option<String>,
    /// Attenuated scopes verified for this peer call (`SEC-012`).
    pub scopes: Vec<String>,
    /// Verified delegation chain (outermost first).
    pub delegation_chain: Vec<String>,
    /// Whether mTLS chain + identity were verified.
    pub verified_via_mtls: bool,
    /// Whether a bearer/RFC 8693 token was verified.
    pub verified_via_token: bool,
}

/// Boundary trait authenticating inbound peer callers via mTLS SPIFFE and/or RFC 8693 tokens (`FED-008`).
pub trait PeerIdentityVerifier: Send + Sync + 'static {
    /// Verifies the caller's mTLS certificate and/or exchanged OAuth token.
    fn verify<'a>(
        &'a self,
        input: PeerAuthInput<'a>,
    ) -> BoxFuture<'a, NgcResult<AuthenticatedPeer>>;
}

/// Fail-closed default [`PeerIdentityVerifier`] rejecting all unconfigured inbound requests.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedPeerVerifier;

impl PeerIdentityVerifier for FailClosedPeerVerifier {
    fn verify<'a>(
        &'a self,
        _input: PeerAuthInput<'a>,
    ) -> BoxFuture<'a, NgcResult<AuthenticatedPeer>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "peer identity verifier not configured",
            ))
        })
    }
}

/// Static allow-list [`PeerIdentityVerifier`] for deterministic mTLS/token verification and tests.
#[derive(Debug, Clone, Default)]
pub struct StaticPeerVerifier {
    /// Allowed SPIFFE SAN URIs (empty = any verified mTLS SPIFFE SAN accepted).
    pub allowed_spiffe_ids: BTreeSet<String>,
    /// Explicit mTLS SPIFFE SAN -> `(tenant_id, scopes)` bindings (`FED-008`, `INV-09`).
    pub spiffe_bindings: BTreeMap<String, (String, Vec<String>)>,
    /// Accepted bearer tokens mapped to `(subject, tenant_id, scopes)`.
    pub tokens: BTreeMap<String, (String, String, Vec<String>)>,
    /// Whether verified mTLS client cert is required.
    pub require_mtls: bool,
    /// Whether a bearer token is required.
    pub require_token: bool,
}

impl PeerIdentityVerifier for StaticPeerVerifier {
    fn verify<'a>(
        &'a self,
        input: PeerAuthInput<'a>,
    ) -> BoxFuture<'a, NgcResult<AuthenticatedPeer>> {
        let tls = input.tls_evidence.cloned();
        let bearer = input.bearer_token.map(str::to_owned);
        let claimed_tenant = input.claimed_tenant_id.to_owned();
        let claimed_principal = input.claimed_principal.cloned();
        let allowed_spiffe = self.allowed_spiffe_ids.clone();
        let spiffe_bindings = self.spiffe_bindings.clone();
        let tokens = self.tokens.clone();
        let require_mtls = self.require_mtls;
        let require_token = self.require_token;

        Box::pin(async move {
            if require_mtls && allowed_spiffe.is_empty() && spiffe_bindings.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "mTLS requires non-empty allowed_spiffe_ids or spiffe_bindings",
                ));
            }
            let mut spiffe_id = None;
            let mut verified_via_mtls = false;
            if let Some(cert) = tls.as_ref()
                && cert.chain_verified
            {
                if allowed_spiffe.is_empty() && spiffe_bindings.is_empty() {
                    spiffe_id = cert
                        .san_uris
                        .iter()
                        .find(|u| u.starts_with("spiffe://"))
                        .cloned()
                        .or_else(|| cert.san_uris.first().cloned());
                    verified_via_mtls = spiffe_id.is_some() || cert.subject_dn.is_some();
                } else if !allowed_spiffe.is_empty() {
                    if let Some(matched) =
                        cert.san_uris.iter().find(|u| allowed_spiffe.contains(*u))
                    {
                        spiffe_id = Some(matched.clone());
                        verified_via_mtls = true;
                    } else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::Unauthenticated,
                            "client certificate SPIFFE SAN is not allowlisted",
                        ));
                    }
                } else if let Some(matched) = cert
                    .san_uris
                    .iter()
                    .find(|u| spiffe_bindings.contains_key(*u))
                {
                    spiffe_id = Some(matched.clone());
                    verified_via_mtls = true;
                } else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "client certificate SPIFFE SAN is not bound to an authorized tenant",
                    ));
                }
            }

            if require_mtls && !verified_via_mtls {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "verified mTLS client certificate required",
                ));
            }

            let mut verified_via_token = false;
            let mut token_subject = None;
            let mut token_tenant = None;
            let mut token_scopes = Vec::new();
            if let Some(tok) = bearer.as_deref() {
                // Hash-and-scan all entries in constant time to avoid token lookup timing leaks.
                let tok_digest = sha256(tok.as_bytes());
                let mut matched_entry: Option<(String, String, Vec<String>)> = None;
                for (expected_tok, val) in &tokens {
                    let expected_digest = sha256(expected_tok.as_bytes());
                    if ct_eq(&tok_digest, &expected_digest) {
                        matched_entry = Some(val.clone());
                    }
                }
                if let Some((sub, tenant, scopes)) = matched_entry {
                    verified_via_token = true;
                    token_subject = Some(sub);
                    token_tenant = Some(tenant);
                    token_scopes = scopes;
                } else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "invalid peer bearer token",
                    ));
                }
            } else if require_token {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "peer bearer token required",
                ));
            }

            if !verified_via_mtls && !verified_via_token {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "missing mTLS or token peer authentication",
                ));
            }

            let (tenant_id, scopes) = if verified_via_token {
                if !claimed_tenant.trim().is_empty()
                    && token_tenant.as_deref() != Some(claimed_tenant.trim())
                {
                    return Err(forbidden_error());
                }
                let t = token_tenant.unwrap_or_default();
                // Cross-check mTLS SPIFFE tenant binding when both mTLS and bearer token are presented.
                if verified_via_mtls && !spiffe_bindings.is_empty() {
                    let Some(ref sid) = spiffe_id else {
                        return Err(forbidden_error());
                    };
                    let Some((bound_tenant, _)) = spiffe_bindings.get(sid) else {
                        return Err(forbidden_error());
                    };
                    if bound_tenant != &t {
                        return Err(forbidden_error());
                    }
                }
                (t, token_scopes)
            } else {
                let Some(ref sid) = spiffe_id else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "mTLS-only peer authentication requires a verified SPIFFE SAN",
                    ));
                };
                let Some((bound_tenant, bound_scopes)) = spiffe_bindings.get(sid) else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "mTLS SPIFFE identity is not bound to an authorized tenant/scope entry",
                    ));
                };
                if !claimed_tenant.trim().is_empty() && claimed_tenant.trim() != bound_tenant {
                    return Err(forbidden_error());
                }
                (bound_tenant.clone(), bound_scopes.clone())
            };
            if tenant_id.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "authenticated peer call missing tenant_id",
                ));
            }

            let subject = token_subject
                .or_else(|| spiffe_id.clone())
                .or_else(|| tls.and_then(|c| c.subject_dn))
                .unwrap_or_else(|| "peer-service".to_owned());

            let delegation_chain = claimed_principal
                .map(|p| {
                    p.delegation_chain
                        .iter()
                        .filter(|d| !contains_sensitive_credential_value(d))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            Ok(AuthenticatedPeer {
                subject,
                tenant_id,
                spiffe_id,
                scopes,
                delegation_chain,
                verified_via_mtls,
                verified_via_token,
            })
        })
    }
}

/// RPC action evaluated by [`PeerPolicyAuthorizer`] (`FED-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerAction {
    /// `Describe` metadata/SDL retrieval.
    Describe,
    /// `Query` read execution.
    Query,
    /// `Mutate` side-effecting / dry-run execution.
    Mutate,
    /// `Subscribe` event stream.
    Subscribe,
    /// `StartTask` A2A task creation.
    StartTask,
    /// `GetTask` A2A task polling.
    GetTask,
    /// `CancelTask` A2A task cancellation.
    CancelTask,
    /// `WatchTask` A2A task streaming.
    WatchTask,
    /// `Sketch` read-only join verification.
    Sketch,
    /// `Explain` query plan inspection.
    Explain,
}

/// Authorization decision returned by [`PeerPolicyAuthorizer`] (`FED-008`, `FED-011`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerAuthzDecision {
    /// `true` iff local Cedar policy permits the call.
    pub allowed: bool,
    /// Whether local policy marks or preserves Rule-of-Two cross-node taint.
    pub tainted_dataflow: bool,
    /// Optional Cedar-scoped `EmbeddingSpace` propagated to vector branches (`FED-011`).
    pub embedding_space: Option<String>,
    /// Effective authorized scopes.
    pub effective_scopes: Vec<String>,
}

/// Boundary trait evaluating local node Cedar authorization and `ApprovalProof` (`FED-008`, `FED-010`).
pub trait PeerPolicyAuthorizer: Send + Sync + 'static {
    /// Evaluates local authorization for `(peer, action, operation, ctx)`.
    fn authorize<'a>(
        &'a self,
        peer: &'a AuthenticatedPeer,
        action: PeerAction,
        operation: &'a str,
        ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>>;

    /// Verifies `MutateRequest.approval` (`ApprovalProof`) and replay protection (`FED-010`).
    ///
    /// Fails closed by default: implementations MUST override this method with cryptographic
    /// signature and replay verification before authorizing peer mutations.
    fn verify_approval<'a>(
        &'a self,
        _peer: &'a AuthenticatedPeer,
        _req: &'a MutateRequest,
        _ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<()>> {
        Box::pin(async { Err(forbidden_error()) })
    }
}

/// Fail-closed default [`PeerPolicyAuthorizer`] denying every peer call.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllAuthorizer;

impl PeerPolicyAuthorizer for DenyAllAuthorizer {
    fn authorize<'a>(
        &'a self,
        _peer: &'a AuthenticatedPeer,
        _action: PeerAction,
        _operation: &'a str,
        _ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
        Box::pin(async { Ok(PeerAuthzDecision::default()) })
    }
}

/// Test/dev [`PeerPolicyAuthorizer`] permitting all operations after identity verification.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAuthorizer;

impl PeerPolicyAuthorizer for AllowAllAuthorizer {
    fn authorize<'a>(
        &'a self,
        peer: &'a AuthenticatedPeer,
        _action: PeerAction,
        _operation: &'a str,
        ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
        let scopes = peer.scopes.clone();
        let tainted = ctx.tainted_dataflow;
        let space = ctx.embedding_space.clone();
        Box::pin(async move {
            Ok(PeerAuthzDecision {
                allowed: true,
                tainted_dataflow: tainted,
                embedding_space: space,
                effective_scopes: scopes,
            })
        })
    }
}

/// Compact peer execution receipt returned across node boundaries (`FED-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GapPeerReceipt {
    /// Executing peer's `node_id`.
    pub peer_node_id: String,
    /// BLAKE3 hex digest of the executing operation/spec on the peer.
    pub peer_spec_hash: String,
    /// Hex-encoded local Cedar policy version active at execution time.
    pub peer_policy_version_hex: String,
    /// BLAKE3 hex hash of the peer's local audit record.
    pub peer_audit_record_hash: String,
    /// BLAKE3 hex hash of the peer's result payload.
    pub peer_result_hash: String,
    /// Optional peer Ed25519 signature over the receipt payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Hook notified when a peer RPC produces a [`GapPeerReceipt`] (`FED-011`).
pub trait PeerReceiptHook: Send + Sync + 'static {
    /// Records or attaches a compact peer execution receipt.
    fn record_receipt<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        receipt: GapPeerReceipt,
    ) -> BoxFuture<'a, NgcResult<()>>;
}

/// Default no-op [`PeerReceiptHook`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPeerReceiptHook;

impl PeerReceiptHook for NoopPeerReceiptHook {
    fn record_receipt<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _receipt: GapPeerReceipt,
    ) -> BoxFuture<'a, NgcResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Validated, credential-scrubbed inbound peer call context (`INV-09`, `INV-20`, `SEC-011`).
#[derive(Debug, Clone)]
pub struct InboundPeerContext {
    /// Advanced `CallContext` with `hop_count + 1`, `local_node_id` appended to `trace_path`,
    /// decremented `remaining_cost_units`, and scrubbed principal/request fields.
    pub forwarded_ctx: CallContext,
    /// Verified tenant identifier (`INV-09`).
    pub tenant_id: String,
    /// Sanitized correlation request ID.
    pub request_id: String,
    /// Sanitized W3C `traceparent`.
    pub traceparent: String,
    /// Pinned snapshot generation requested by caller (`0` if unspecified).
    pub snapshot_generation: u64,
    /// Idempotency key for mutating operations (`NGC-030`).
    pub idempotency_key: String,
    /// Cross-node Rule-of-Two taint flag propagated across steps (`FED-010`, `FED-011`).
    pub tainted_dataflow: bool,
    /// Propagated Cedar `EmbeddingSpace` identifier (`FED-011`).
    pub embedding_space: Option<String>,
    /// Candidate `EmbeddingSpace` identifiers extracted from request arguments/`foreach`/`subqueries`
    /// so local Cedar policies still enforce `EmbeddingSpace` restrictions when `x-gap-embedding-space`
    /// is omitted (`FED-008`, `FED-011`, `VEC-008`).
    pub candidate_embedding_spaces: Vec<String>,
    /// Optional caller-pinned operation `desc_hash` (`INV-08`).
    pub operation_desc_hash_hint: Option<String>,
    /// Whether the caller requested a [`GapPeerReceipt`] (`FED-011`).
    pub receipt_requested: bool,
    /// Scrubbed non-credential metadata (never contains bearer tokens, `SEC-011`).
    pub sanitized_metadata: BTreeMap<String, String>,
    /// Authenticated peer identity (when authentication ran).
    pub peer: Option<AuthenticatedPeer>,
    /// Opaque per-RPC pinned snapshot handle shared across authz, execution, and receipts (`INV-01`).
    pub pinned_snapshot: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// Batch execution output returned by [`NgcPeerBackend::execute_query_batch`] (`FED-007`).
#[derive(Debug, Clone)]
pub struct PeerBatchQueryResult {
    /// Per-input-row results aligned 1:1 with the input slice.
    pub per_input_rows: Vec<NgcResult<Vec<prost_types::Struct>>>,
    /// Actual upstream calls executed by the peer backend (`Complete.upstream_calls`, `FED-007`).
    pub upstream_calls: u32,
    /// Whether any upstream branch response was truncated by `max_response_bytes` (`NGC-027`).
    pub truncated: bool,
}

/// Plane 1 execution backend trait invoked by [`NgcPeerService`] after `INV-20`, auth, and Cedar checks (`FED-002`).
pub trait NgcPeerBackend: Send + Sync + 'static {
    /// Pins per-RPC state (e.g., `Arc<Snapshot>`) into `ctx` once before authz/execution (`INV-01`).
    fn prepare_rpc_context(&self, _ctx: &mut InboundPeerContext) {}

    /// Returns the peer's current pinned snapshot generation (`INV-01`, `INV-08`).
    fn current_snapshot_generation(&self) -> Option<u64> {
        None
    }

    /// Returns the pinned snapshot generation associated with `ctx` (`INV-01`).
    fn pinned_snapshot_generation_for_ctx(&self, _ctx: &InboundPeerContext) -> Option<u64> {
        self.current_snapshot_generation()
    }

    /// Returns the peer's current BLAKE3 `desc_hash` (64-hex) for `operation`, if known (`INV-08`).
    fn operation_desc_hash(&self, _operation: &str) -> Option<String> {
        None
    }

    /// Returns the operation `desc_hash` using the snapshot pinned on `ctx` (`INV-01`, `INV-08`).
    fn operation_desc_hash_for_ctx(
        &self,
        _ctx: &InboundPeerContext,
        operation: &str,
    ) -> Option<String> {
        self.operation_desc_hash(operation)
    }

    /// Returns the canonical operation ID (e.g., `"payments.charge"`) for `operation` on `ctx`.
    fn canonical_operation_id_for_ctx(
        &self,
        _ctx: &InboundPeerContext,
        _operation: &str,
    ) -> Option<String> {
        None
    }

    /// Executes `Describe` on the local peer node.
    fn describe<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: DescribeRequest,
    ) -> BoxFuture<'a, NgcResult<DescribeResponse>>;

    /// Executes a single (non-`foreach`) read query on the local peer node.
    fn execute_query_single<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>>;

    /// Executes a deduplicated batch of variable sets (`QueryRequest.foreach`) in one call (`FED-007`, `INV-18`).
    fn execute_query_batch<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        operation: &'a str,
        base_req: &'a QueryRequest,
        inputs: Vec<serde_json::Map<String, serde_json::Value>>,
    ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>>;

    /// Executes a coalesced `gap.peer.subgraph_query` request under a single pinned snapshot generation (`FED-012`).
    fn execute_subgraph_query<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
        self.execute_query_single(ctx, req)
    }

    /// Executes a mutation on the local peer node (`FED-010`).
    fn mutate<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: MutateRequest,
    ) -> BoxFuture<'a, NgcResult<MutateResponse>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "Mutate is not implemented by this peer backend",
            ))
        })
    }

    /// Streams subscription events (`FED-002`).
    fn subscribe<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: SubscribeRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<Event>>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "Subscribe is not implemented by this peer backend",
            ))
        })
    }

    /// Starts an async task (`FED-002`).
    fn start_task<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: StartTaskRequest,
    ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "StartTask is not implemented by this peer backend",
            ))
        })
    }

    /// Polls task status (`FED-002`).
    fn get_task<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: GetTaskRequest,
    ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "GetTask is not implemented by this peer backend",
            ))
        })
    }

    /// Cancels a running task (`FED-002`).
    fn cancel_task<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: CancelTaskRequest,
    ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "CancelTask is not implemented by this peer backend",
            ))
        })
    }

    /// Streams task updates (`FED-002`).
    fn watch_task<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: WatchTaskRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<TaskStatus>>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "WatchTask is not implemented by this peer backend",
            ))
        })
    }

    /// Executes a privacy-preserving column `Sketch` (`FED-006`, `NGC-050`).
    fn sketch<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: SketchRequest,
    ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "Sketch is not implemented by this peer backend",
            ))
        })
    }

    /// Reports node readiness (`FED-004`, `NGC-070`).
    fn health<'a>(&'a self, _req: HealthRequest) -> BoxFuture<'a, NgcResult<HealthResponse>> {
        Box::pin(async {
            Ok(HealthResponse {
                status: gap_proto::ngc::v1::ServingStatus::Serving as i32,
                version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                details: None,
            })
        })
    }

    /// Returns the planned query explanation (`FED-002`).
    fn explain<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<ExplainResponse>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "Explain is not implemented by this peer backend",
            ))
        })
    }

    /// Optional hook constructing a compact [`GapPeerReceipt`] after query/mutation (`FED-011`).
    fn build_receipt(
        &self,
        _ctx: &InboundPeerContext,
        _operation: &str,
        _result_hash: &str,
    ) -> Option<GapPeerReceipt> {
        None
    }
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn is_extended_sensitive_key(key: &str) -> bool {
    if is_sensitive_metadata_key(key) {
        return true;
    }
    let lower = key.to_ascii_lowercase();
    lower.contains("jwt")
        || lower.contains("auth")
        || lower.contains("session")
        || lower.contains("bearer")
        || lower.contains("credential")
        || lower.contains("pass")
}

fn contains_bearer_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0_usize;
    while i + 6 < bytes.len() {
        if bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && let Some(next_ch) = value[i + 6..].chars().next()
            && (next_ch.is_whitespace() || next_ch.is_control())
        {
            return true;
        }
        if let Some(ch) = value[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn is_valid_b64url_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let trimmed = seg.trim_end_matches('=');
    let pad_len = seg.len() - trimmed.len();
    if pad_len > 2 || trimmed.is_empty() {
        return false;
    }
    if pad_len > 0 && !seg.len().is_multiple_of(4) {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_jose_run_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'.')
}

fn is_valid_b64url_or_eq_prefix(seg: &str) -> bool {
    if is_valid_b64url_segment(seg) {
        return true;
    }
    if let Some((before_eq, _)) = seg.split_once('=') {
        return !before_eq.is_empty() && is_valid_b64url_segment(before_eq);
    }
    false
}

fn run_contains_compact_jose(run: &str) -> bool {
    let segs: Vec<&str> = run.split('.').collect();
    if segs.len() < 3 {
        return false;
    }
    for (i, &seg) in segs.iter().enumerate() {
        if i + 2 >= segs.len() {
            break;
        }
        if !gap_sec::vault::segment_starts_or_embeds_jose_header(seg) {
            continue;
        }
        // 1. 3-segment JWS (`h.p.s`, including suffixed/wrapped/`=`-delimited runs like `jwt=h.p.s=1`)
        if is_valid_b64url_or_eq_prefix(segs[i + 1]) && is_valid_b64url_or_eq_prefix(segs[i + 2]) {
            return true;
        }
        // 2. 5-segment RFC 7516 JWE (`h.ek.iv.ct.tag`, including `dir` mode `h..iv.ct.tag`)
        if i + 4 < segs.len()
            && (segs[i + 1].is_empty() || is_valid_b64url_or_eq_prefix(segs[i + 1]))
            && is_valid_b64url_or_eq_prefix(segs[i + 2])
            && is_valid_b64url_or_eq_prefix(segs[i + 3])
            && is_valid_b64url_or_eq_prefix(segs[i + 4])
        {
            return true;
        }
        // 3. Unsecured RFC 7519 §6 JWT (`alg=none`, `h.p.` including dot-wrapped `v1.h.p..end` or `h.p.=1`)
        if is_valid_b64url_or_eq_prefix(segs[i + 1])
            && (segs[i + 2].is_empty() || segs[i + 2].starts_with('='))
        {
            return true;
        }
    }
    false
}

fn is_compact_jose_like(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut pos = 0_usize;
    while pos < bytes.len() {
        while pos < bytes.len() && !is_jose_run_byte(bytes[pos]) {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let run_start = pos;
        while pos < bytes.len() && is_jose_run_byte(bytes[pos]) {
            pos += 1;
        }
        if run_contains_compact_jose(&value[run_start..pos]) {
            return true;
        }
    }
    false
}

fn contains_sensitive_credential_value(value: &str) -> bool {
    contains_bearer_prefix(value)
        || is_compact_jose_like(value)
        || contains_builtin_secret_pattern(value)
}

fn sanitize_metadata(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        if is_extended_sensitive_key(k) || contains_sensitive_credential_value(v) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

fn sanitize_principal(principal: &Principal) -> Principal {
    let mut attrs = std::collections::HashMap::new();
    for (k, v) in &principal.attributes {
        if is_extended_sensitive_key(k) || contains_sensitive_credential_value(v) {
            continue;
        }
        attrs.insert(k.clone(), v.clone());
    }
    let clean_id = if contains_sensitive_credential_value(&principal.id) {
        String::new()
    } else {
        principal.id.clone()
    };
    let clean_delegation = principal
        .delegation_chain
        .iter()
        .filter(|d| !contains_sensitive_credential_value(d))
        .cloned()
        .collect();
    let clean_scopes = principal
        .scopes
        .iter()
        .filter(|s| !contains_sensitive_credential_value(s))
        .cloned()
        .collect();
    Principal {
        id: clean_id,
        kind: principal.kind,
        delegation_chain: clean_delegation,
        scopes: clean_scopes,
        attributes: attrs,
    }
}

fn extract_bearer_from_metadata(metadata: &BTreeMap<String, String>) -> Option<&str> {
    let raw = metadata
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())?;
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}

fn sha256_digest(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0_u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (i, word) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0_u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hash_query_chunk_into(hasher: &mut Blake3Hasher, chunk: &QueryResponse) {
    let encoded = chunk.encode_to_vec();
    let len_le = (encoded.len() as u64).to_le_bytes();
    hasher.update(&len_le);
    hasher.update(&encoded);
}

fn canonical_mutate_result_hash(resp: &MutateResponse) -> String {
    let result_json = resp
        .result
        .as_ref()
        .map(crate::error::prost_struct_to_json_map)
        .map_or(serde_json::Value::Null, serde_json::Value::Object);
    let err_json = resp.error.as_ref().map_or(serde_json::Value::Null, |e| {
        serde_json::json!({
            "code": e.code,
            "message": e.message,
        })
    });
    let canonical = serde_json::json!({
        "compensation_token": resp.compensation_token,
        "error": err_json,
        "outcome": resp.outcome,
        "result": result_json,
        "was_replayed": resp.was_replayed,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = sha256_digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Validates and advances inbound [`CallContext`] enforcing `INV-20` loop detection, hop ceiling,
/// deadline/cost budgets, tenant isolation (`INV-09`), and zero bearer passthrough (`SEC-011`).
///
/// # Errors
///
/// - [`NgcErrorCode::Cancelled`] if `scope.cancel` is cancelled.
/// - [`NgcErrorCode::FailedPrecondition`] (`GAP_LOOP_DETECTED` / `GAP_HOP_LIMIT`) on `INV-20` violations.
/// - [`NgcErrorCode::DeadlineExceeded`] if the deadline has passed.
/// - [`NgcErrorCode::ResourceExhausted`] if `remaining_cost_units < required_cost_units`.
/// - [`NgcErrorCode::PermissionDenied`] (`GAP_FORBIDDEN`) if `tenant_id` is empty or mismatches `auth_tenant`.
#[allow(clippy::too_many_arguments)]
pub fn validate_and_advance_inbound_context(
    incoming: Option<&CallContext>,
    scope: &CallScope,
    auth_tenant: Option<&str>,
    local_node_id: &str,
    max_hops: u8,
    now_ms: i64,
    required_cost_units: u32,
) -> NgcResult<InboundPeerContext> {
    if scope.cancel.is_cancelled() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::Cancelled,
            "inbound peer request cancelled",
        ));
    }
    if Instant::now() >= scope.deadline {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "inbound peer call scope deadline exceeded",
        ));
    }
    if max_hops == 0 || max_hops > MAX_PEER_ALLOWED_HOPS {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("max_hops {max_hops} must be in 1..={MAX_PEER_ALLOWED_HOPS}"),
        ));
    }
    if local_node_id.trim().is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "local_node_id must not be empty",
        ));
    }

    let base = incoming.cloned().unwrap_or_default();

    if base.deadline_unix_ms < 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "inbound peer CallContext.deadline_unix_ms must not be negative",
        ));
    }
    if base.trace_path.len() > usize::from(max_hops) {
        return Err(hop_limit_error(
            u32::try_from(base.trace_path.len()).unwrap_or(u32::MAX),
            max_hops,
        ));
    }
    if base.trace_path.iter().any(|entry| entry.trim().is_empty()) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "inbound peer CallContext.trace_path entries must be non-empty",
        ));
    }
    let local_trimmed = local_node_id.trim();
    if base
        .trace_path
        .iter()
        .any(|visited| visited.trim() == local_trimmed)
    {
        return Err(loop_detected_error(local_node_id));
    }
    if base.hop_count > 0 && base.trace_path.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "inbound peer CallContext.trace_path must not be empty when hop_count > 0",
        ));
    }
    if base.trace_path.len() > base.hop_count as usize {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "inbound peer CallContext.trace_path length exceeds hop_count",
        ));
    }

    let next_hop = base
        .hop_count
        .checked_add(1)
        .ok_or_else(|| hop_limit_error(u32::MAX, max_hops))?;
    if next_hop > u32::from(max_hops) {
        return Err(hop_limit_error(next_hop, max_hops));
    }

    if base.deadline_unix_ms > 0 && base.deadline_unix_ms <= now_ms {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "inbound peer CallContext.deadline_unix_ms expired",
        ));
    }

    if required_cost_units > 0 && base.remaining_cost_units < required_cost_units {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::ResourceExhausted,
            format!(
                "GAP_BUDGET_EXCEEDED: remaining_cost_units {} < required {required_cost_units}",
                base.remaining_cost_units
            ),
        ));
    }

    let claimed_tenant = if !base.tenant_id.trim().is_empty() {
        base.tenant_id.trim().to_owned()
    } else {
        scope.tenant_id.trim().to_owned()
    };
    let effective_tenant = match auth_tenant.map(str::trim).filter(|t| !t.is_empty()) {
        Some(verified) => {
            if !claimed_tenant.is_empty() && claimed_tenant != verified {
                return Err(forbidden_error());
            }
            verified.to_owned()
        }
        None => {
            if claimed_tenant.is_empty() {
                return Err(forbidden_error());
            }
            claimed_tenant
        }
    };

    let clean_request_id = [base.request_id.as_str(), scope.request_id.as_str()]
        .into_iter()
        .find(|s| !s.is_empty() && !contains_sensitive_credential_value(s))
        .unwrap_or("")
        .to_owned();
    let clean_traceparent = [base.traceparent.as_str(), scope.traceparent.as_str()]
        .into_iter()
        .find(|s| !s.is_empty() && !contains_sensitive_credential_value(s))
        .unwrap_or("")
        .to_owned();

    let mut next_trace_path = base.trace_path;
    next_trace_path.push(local_node_id.to_owned());

    let sanitized_principal = base.principal.as_ref().map(sanitize_principal);
    let tainted_from_meta = scope
        .metadata
        .get(HDR_TAINTED_DATAFLOW)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        || base
            .principal
            .as_ref()
            .and_then(|p| p.attributes.get("tainted_dataflow"))
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let embedding_space = scope
        .metadata
        .get(HDR_EMBEDDING_SPACE)
        .cloned()
        .or_else(|| {
            base.principal
                .as_ref()
                .and_then(|p| p.attributes.get("embedding_space"))
                .cloned()
        })
        .filter(|s| !s.trim().is_empty() && !contains_sensitive_credential_value(s));
    let operation_desc_hash_hint = scope
        .metadata
        .get(HDR_PINNED_DESC_HASH)
        .cloned()
        .filter(|s| !s.trim().is_empty() && !contains_sensitive_credential_value(s));
    let receipt_requested = scope
        .metadata
        .get(HDR_REQUEST_PEER_RECEIPT)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let clean_idempotency_key = if contains_sensitive_credential_value(&base.idempotency_key) {
        String::new()
    } else {
        base.idempotency_key
    };

    let sanitized_metadata = sanitize_metadata(&scope.metadata);

    let forwarded_ctx = CallContext {
        tenant_id: effective_tenant.clone(),
        request_id: clean_request_id.clone(),
        traceparent: clean_traceparent.clone(),
        deadline_unix_ms: base.deadline_unix_ms,
        remaining_cost_units: base
            .remaining_cost_units
            .saturating_sub(required_cost_units),
        principal: sanitized_principal,
        hop_count: next_hop,
        trace_path: next_trace_path,
        idempotency_key: clean_idempotency_key.clone(),
        snapshot_generation: base.snapshot_generation,
    };

    Ok(InboundPeerContext {
        forwarded_ctx,
        tenant_id: effective_tenant,
        request_id: clean_request_id,
        traceparent: clean_traceparent,
        snapshot_generation: base.snapshot_generation,
        idempotency_key: clean_idempotency_key,
        tainted_dataflow: tainted_from_meta,
        embedding_space,
        candidate_embedding_spaces: Vec::new(),
        operation_desc_hash_hint,
        receipt_requested,
        sanitized_metadata,
        peer: None,
        pinned_snapshot: None,
    })
}

fn push_unique_embedding_space(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_owned());
    }
}

fn resolve_placeholders_with_vars(
    val: &serde_json::Value,
    vars: &serde_json::Map<String, serde_json::Value>,
    depth: usize,
) -> NgcResult<serde_json::Value> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach placeholder nesting exceeds maximum depth",
        ));
    }
    match val {
        serde_json::Value::String(s) if s.starts_with('$') => {
            let var_name = &s[1..];
            Ok(vars.get(var_name).cloned().unwrap_or_else(|| val.clone()))
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(resolve_placeholders_with_vars(item, vars, depth + 1)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    resolve_placeholders_with_vars(v, vars, depth + 1)?,
                );
            }
            Ok(serde_json::Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn inspect_space_value(
    val: &serde_json::Value,
    field_label: &str,
    out: &mut Vec<String>,
) -> NgcResult<()> {
    match val {
        serde_json::Value::Null => Ok(()),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('$') {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unresolved placeholder in `{field_label}`"),
                ));
            }
            push_unique_embedding_space(out, trimmed);
            Ok(())
        }
        _ => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("`{field_label}` must be a string"),
        )),
    }
}

fn inspect_original_args_object(
    orig: &serde_json::Map<String, serde_json::Value>,
    prefix: &str,
    out: &mut Vec<String>,
) -> NgcResult<()> {
    if let Some(space_val) = orig.get("space") {
        inspect_space_value(space_val, &format!("{prefix}.space"), out)?;
    }
    if let Some(input_val) = orig.get("input")
        && let Some(input_obj) = input_val.as_object()
        && let Some(space_val) = input_obj.get("space")
    {
        inspect_space_value(space_val, &format!("{prefix}.input.space"), out)?;
    }
    Ok(())
}

fn inspect_compensation_token_value(
    tok_val: &serde_json::Value,
    prefix: &str,
    out: &mut Vec<String>,
) -> NgcResult<()> {
    match tok_val {
        serde_json::Value::String(tok) => {
            if let Ok(serde_json::Value::Object(tok_map)) =
                serde_json::from_str::<serde_json::Value>(tok)
            {
                if let Some(space_val) = tok_map.get("space") {
                    inspect_space_value(space_val, &format!("{prefix}.space"), out)?;
                }
                if let Some(input_obj) = tok_map.get("input").and_then(serde_json::Value::as_object)
                    && let Some(space_val) = input_obj.get("space")
                {
                    inspect_space_value(space_val, &format!("{prefix}.input.space"), out)?;
                }
            }
        }
        serde_json::Value::Object(tok_map) => {
            if let Some(space_val) = tok_map.get("space") {
                inspect_space_value(space_val, &format!("{prefix}.space"), out)?;
            }
            if let Some(input_obj) = tok_map.get("input").and_then(serde_json::Value::as_object)
                && let Some(space_val) = input_obj.get("space")
            {
                inspect_space_value(space_val, &format!("{prefix}.input.space"), out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_embedding_spaces_from_map_strict(
    map: &serde_json::Map<String, serde_json::Value>,
    out: &mut Vec<String>,
) -> NgcResult<()> {
    if let Some(space_val) = map.get("space") {
        inspect_space_value(space_val, "arguments.space", out)?;
    }
    if let Some(input_val) = map.get("input")
        && let Some(input_obj) = input_val.as_object()
    {
        if let Some(space_val) = input_obj.get("space") {
            inspect_space_value(space_val, "arguments.input.space", out)?;
        }
        if let Some(orig_obj) = input_obj
            .get("originalArguments")
            .and_then(serde_json::Value::as_object)
        {
            inspect_original_args_object(orig_obj, "arguments.input.originalArguments", out)?;
        }
        if let Some(tok_val) = input_obj.get("compensationToken") {
            inspect_compensation_token_value(tok_val, "arguments.input.compensationToken", out)?;
        }
    }
    if let Some(orig_obj) = map
        .get("originalArguments")
        .and_then(serde_json::Value::as_object)
    {
        inspect_original_args_object(orig_obj, "arguments.originalArguments", out)?;
    }
    if let Some(tok_val) = map.get("compensationToken") {
        inspect_compensation_token_value(tok_val, "arguments.compensationToken", out)?;
    }
    Ok(())
}

fn extract_embedding_spaces_from_struct(
    st: Option<&prost_types::Struct>,
    out: &mut Vec<String>,
) -> NgcResult<()> {
    let Some(s) = st else {
        return Ok(());
    };
    let map = prost_struct_to_json_map_strict(s)?;
    collect_embedding_spaces_from_map_strict(&map, out)
}

fn collect_embedding_spaces_with_foreach(
    args_map: &serde_json::Map<String, serde_json::Value>,
    foreach: &[gap_proto::ngc::v1::VariableSet],
    out: &mut Vec<String>,
) -> NgcResult<()> {
    if foreach.is_empty() {
        return collect_embedding_spaces_from_map_strict(args_map, out);
    }
    for vs in foreach {
        let vars_map = vs
            .values
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        if let serde_json::Value::Object(resolved_map) = resolve_placeholders_with_vars(
            &serde_json::Value::Object(args_map.clone()),
            &vars_map,
            0,
        )? {
            collect_embedding_spaces_from_map_strict(&resolved_map, out)?;
        }
        collect_embedding_spaces_from_map_strict(&vars_map, out)?;
    }
    Ok(())
}

fn merge_embedding_spaces(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(base.len() + extra.len());
    for s in base {
        push_unique_embedding_space(&mut out, s);
    }
    for s in extra {
        push_unique_embedding_space(&mut out, s);
    }
    out
}

fn validate_optional_struct(st: Option<&prost_types::Struct>) -> NgcResult<()> {
    if let Some(s) = st {
        let _ = prost_struct_to_json_map_strict(s)?;
    }
    Ok(())
}

fn validate_sketch_request(req: &SketchRequest, max_sample_size: u32) -> NgcResult<()> {
    if req.operation.trim().is_empty() || req.field_path.trim().is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "SketchRequest.operation and field_path must be non-empty",
        ));
    }
    if req.salt.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "SketchRequest.salt must be non-empty (NGC-050)",
        ));
    }
    if req.sample_size == 0 || req.sample_size > max_sample_size {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "SketchRequest.sample_size {} must be in 1..={max_sample_size}",
                req.sample_size
            ),
        ));
    }
    validate_optional_struct(req.arguments.as_ref())?;
    Ok(())
}

fn is_readonly_scope(scope: &str) -> bool {
    let lower = scope.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "read" | "sketch" | "query")
        || lower.starts_with("read:")
        || lower.starts_with("sketch:")
        || lower.starts_with("query:")
        || lower.ends_with(".read")
        || lower.ends_with(":read")
}

fn has_non_readonly_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|s| !is_readonly_scope(s))
}

/// Inbound `NgcPeerService` implementing [`Connector`] over Plane 1 traits (`FED-002`).
pub struct NgcPeerService<
    B,
    V = FailClosedPeerVerifier,
    A = DenyAllAuthorizer,
    R = NoopPeerReceiptHook,
> {
    config: NgcPeerConfig,
    backend: Arc<B>,
    verifier: Arc<V>,
    authorizer: Arc<A>,
    receipt_hook: Arc<R>,
}

impl<B> NgcPeerService<B, FailClosedPeerVerifier, DenyAllAuthorizer, NoopPeerReceiptHook>
where
    B: NgcPeerBackend,
{
    /// Creates a fail-closed [`NgcPeerService`] with default verifier/authorizer.
    #[must_use]
    pub fn new(config: NgcPeerConfig, backend: Arc<B>) -> Self {
        Self {
            config,
            backend,
            verifier: Arc::new(FailClosedPeerVerifier),
            authorizer: Arc::new(DenyAllAuthorizer),
            receipt_hook: Arc::new(NoopPeerReceiptHook),
        }
    }
}

impl<B, V, A, R> NgcPeerService<B, V, A, R>
where
    B: NgcPeerBackend,
    V: PeerIdentityVerifier,
    A: PeerPolicyAuthorizer,
    R: PeerReceiptHook,
{
    /// Constructs a fully wired [`NgcPeerService`] with explicit identity, policy, and receipt hooks.
    #[must_use]
    pub fn with_components(
        config: NgcPeerConfig,
        backend: Arc<B>,
        verifier: Arc<V>,
        authorizer: Arc<A>,
        receipt_hook: Arc<R>,
    ) -> Self {
        Self {
            config,
            backend,
            verifier,
            authorizer,
            receipt_hook,
        }
    }

    /// Returns the service's [`NgcPeerConfig`].
    #[must_use]
    pub const fn config(&self) -> &NgcPeerConfig {
        &self.config
    }

    /// Wraps this service in a [`ServerCore`] for gRPC/HTTP serving (`NGC-093`).
    #[must_use]
    pub fn into_server_core(self, server_cfg: ServerConfig) -> Arc<ServerCore<Self>> {
        Arc::new(ServerCore::new(self, server_cfg))
    }

    /// Builds an [`axum::Router`] serving `/gap/ngc/v1/*` over `core` (`NGC-002`, `FED-002`).
    pub fn http_router(core: Arc<ServerCore<Self>>) -> Router {
        http_router_from_core(core)
    }

    /// Builds a [`GrpcService`] serving `gap.ngc.v1.Connector` over `core` (`NGC-001`, `FED-002`).
    #[must_use]
    pub fn grpc_service(core: Arc<ServerCore<Self>>) -> GrpcService<Self> {
        GrpcService::new(core)
    }

    fn ensure_inbound_enabled(&self) -> NgcResult<()> {
        if !self.config.inbound_enabled {
            return Err(forbidden_error());
        }
        self.config.validate()
    }

    async fn authenticate_and_prepare(
        &self,
        incoming_ctx: Option<&CallContext>,
        scope: &CallScope,
        required_cost_units: u32,
    ) -> NgcResult<(AuthenticatedPeer, InboundPeerContext)> {
        self.ensure_inbound_enabled()?;

        let claimed_tenant = incoming_ctx
            .map(|c| c.tenant_id.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(scope.tenant_id.as_str());
        let tls_evidence = current_peer_tls_evidence();
        let bearer_token = extract_bearer_from_metadata(&scope.metadata);

        let mut peer = if self.config.allow_insecure_no_auth
            && tls_evidence.is_none()
            && bearer_token.is_none()
        {
            let tenant = if claimed_tenant.trim().is_empty() {
                "default".to_owned()
            } else {
                claimed_tenant.trim().to_owned()
            };
            AuthenticatedPeer {
                subject: incoming_ctx
                    .and_then(|c| c.principal.as_ref())
                    .map(|p| p.id.clone())
                    .filter(|s| !s.is_empty() && !contains_sensitive_credential_value(s))
                    .unwrap_or_else(|| "insecure-dev-peer".to_owned()),
                tenant_id: tenant,
                spiffe_id: None,
                scopes: incoming_ctx
                    .and_then(|c| c.principal.as_ref())
                    .map(|p| {
                        p.scopes
                            .iter()
                            .filter(|s| !contains_sensitive_credential_value(s))
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| vec!["read:all".to_owned()]),
                delegation_chain: incoming_ctx
                    .and_then(|c| c.principal.as_ref())
                    .map(|p| {
                        p.delegation_chain
                            .iter()
                            .filter(|d| !contains_sensitive_credential_value(d))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default(),
                verified_via_mtls: false,
                verified_via_token: false,
            }
        } else {
            if self.config.require_client_cert
                && !tls_evidence.as_ref().is_some_and(|t| t.chain_verified)
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "verified mTLS client certificate required",
                ));
            }
            let auth_input = PeerAuthInput {
                tls_evidence: tls_evidence.as_ref(),
                bearer_token,
                claimed_tenant_id: claimed_tenant,
                claimed_principal: incoming_ctx.and_then(|c| c.principal.as_ref()),
                metadata: &scope.metadata,
            };
            self.verifier.verify(auth_input).await?
        };
        if contains_sensitive_credential_value(&peer.subject) {
            peer.subject = "peer-service".to_owned();
        }
        peer.delegation_chain
            .retain(|d| !contains_sensitive_credential_value(d));
        peer.scopes
            .retain(|s| !contains_sensitive_credential_value(s));

        let mut inbound_ctx = validate_and_advance_inbound_context(
            incoming_ctx,
            scope,
            Some(&peer.tenant_id),
            &self.config.node_id,
            self.config.max_hops,
            current_unix_ms(),
            required_cost_units,
        )?;
        inbound_ctx.peer = Some(peer.clone());
        self.backend.prepare_rpc_context(&mut inbound_ctx);
        Ok((peer, inbound_ctx))
    }

    async fn authorize_action(
        &self,
        peer: &AuthenticatedPeer,
        action: PeerAction,
        operation: &str,
        ctx: &mut InboundPeerContext,
    ) -> NgcResult<PeerAuthzDecision> {
        let decision = self
            .authorizer
            .authorize(peer, action, operation, ctx)
            .await
            .map_err(|_| forbidden_error())?;
        if !decision.allowed {
            return Err(forbidden_error());
        }
        ctx.tainted_dataflow |= decision.tainted_dataflow;
        // Cedar `decision.embedding_space` is authoritative; fail closed if caller header conflicts.
        if let Some(ref policy_space) = decision.embedding_space {
            let policy_trimmed = policy_space.trim();
            if !policy_trimmed.is_empty() {
                if let Some(ref caller_space) = ctx.embedding_space
                    && caller_space.trim() != policy_trimmed
                {
                    return Err(forbidden_error());
                }
                ctx.embedding_space = Some(policy_trimmed.to_owned());
            }
        }
        Ok(decision)
    }

    fn verify_pinned_generation_and_hash(
        &self,
        ctx: &InboundPeerContext,
        operation: &str,
    ) -> NgcResult<()> {
        if ctx.snapshot_generation != 0
            && let Some(active_gen) = self.backend.pinned_snapshot_generation_for_ctx(ctx)
            && ctx.snapshot_generation != active_gen
        {
            return Err(drift_error(&format!(
                "pinned snapshot generation {} diverged from active {}",
                ctx.snapshot_generation, active_gen
            )));
        }

        if let Some(actual) = self.backend.operation_desc_hash_for_ctx(ctx, operation) {
            if let Some(hint) = ctx.operation_desc_hash_hint.as_deref()
                && !hint.eq_ignore_ascii_case(&actual)
            {
                return Err(drift_error(&format!(
                    "operation `{operation}` caller desc_hash mismatch ({hint} != {actual})"
                )));
            }
            let canonical_op = self.backend.canonical_operation_id_for_ctx(ctx, operation);
            let server_pin = self.config.pinned_desc_hashes.get(operation).or_else(|| {
                canonical_op
                    .as_deref()
                    .and_then(|c| self.config.pinned_desc_hashes.get(c))
            });
            if let Some(server_pin) = server_pin
                && !server_pin.eq_ignore_ascii_case(&actual)
            {
                return Err(drift_error(&format!(
                    "operation `{operation}` pinned desc_hash mismatch ({server_pin} != {actual})"
                )));
            }
        }
        Ok(())
    }
}

impl<B, V, A, R> Connector for NgcPeerService<B, V, A, R>
where
    B: NgcPeerBackend,
    V: PeerIdentityVerifier,
    A: PeerPolicyAuthorizer,
    R: PeerReceiptHook,
{
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        let (peer, mut ctx) = self.authenticate_and_prepare(None, &scope, 0).await?;
        let _ = self
            .authorize_action(&peer, PeerAction::Describe, "", &mut ctx)
            .await?;

        let mut resp = self.backend.describe(&ctx, request).await?;
        if let Some(ref mut desc) = resp.description {
            for op in &mut desc.operations {
                if self.config.subgraph_query_enabled {
                    op.annotations
                        .entry(ANN_PEER_SUBGRAPH_QUERY.to_owned())
                        .or_insert_with(|| "true".to_owned());
                } else {
                    op.annotations.remove(ANN_PEER_SUBGRAPH_QUERY);
                }
            }
        }
        Ok(resp)
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        self.ensure_inbound_enabled()?;

        if request.operation.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "QueryRequest.operation must not be empty",
            ));
        }
        validate_optional_struct(request.arguments.as_ref())?;
        for vs in &request.foreach {
            validate_optional_struct(vs.values.as_ref())?;
        }

        let is_subgraph_query = request.operation == ANN_PEER_SUBGRAPH_QUERY;
        if is_subgraph_query && !self.config.subgraph_query_enabled {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "gap.peer.subgraph_query is disabled on this peer",
            ));
        }
        if is_subgraph_query && !request.foreach.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach batching cannot be combined with gap.peer.subgraph_query",
            ));
        }

        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 1)
            .await?;
        let args_map = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        let mut shared_spaces = Vec::new();
        collect_embedding_spaces_with_foreach(&args_map, &request.foreach, &mut shared_spaces)?;

        if is_subgraph_query {
            let subqueries_val = args_map.get("subqueries").cloned();
            match subqueries_val {
                Some(serde_json::Value::Array(items)) => {
                    if items.is_empty() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "gap.peer.subgraph_query `subqueries` array must not be empty",
                        ));
                    }
                    let mut subquery_checks: Vec<(String, Vec<String>)> =
                        Vec::with_capacity(items.len());
                    for (idx, item) in items.iter().enumerate() {
                        let Some(obj) = item.as_object() else {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                format!("subqueries[{idx}] must be an object"),
                            ));
                        };
                        let Some(op_str) = obj
                            .get("operation")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                format!("subqueries[{idx}].operation must be a non-empty string"),
                            ));
                        };
                        if op_str == ANN_PEER_SUBGRAPH_QUERY {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "nested gap.peer.subgraph_query is not allowed",
                            ));
                        }
                        let mut sq_spaces = Vec::new();
                        match obj.get("arguments") {
                            None | Some(serde_json::Value::Null) => {}
                            Some(serde_json::Value::Object(m)) => {
                                collect_embedding_spaces_with_foreach(
                                    m,
                                    &request.foreach,
                                    &mut sq_spaces,
                                )?;
                            }
                            Some(_) => {
                                return Err(NgcErrorInfo::new(
                                    NgcErrorCode::InvalidArgument,
                                    format!("subqueries[{idx}].arguments must be an object"),
                                ));
                            }
                        }
                        subquery_checks.push((
                            op_str.to_owned(),
                            merge_embedding_spaces(&shared_spaces, &sq_spaces),
                        ));
                    }
                    let mut all_subgraph_spaces = shared_spaces.clone();
                    let mut resolved_embedding_space = ctx
                        .embedding_space
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    for (sq_op, sq_spaces) in &subquery_checks {
                        let mut sq_ctx = ctx.clone();
                        sq_ctx.candidate_embedding_spaces.clone_from(sq_spaces);
                        let decision = self
                            .authorize_action(&peer, PeerAction::Query, sq_op, &mut sq_ctx)
                            .await?;
                        ctx.tainted_dataflow |= sq_ctx.tainted_dataflow | decision.tainted_dataflow;
                        for candidate in [
                            sq_ctx.embedding_space.as_deref(),
                            decision.embedding_space.as_deref(),
                        ] {
                            if let Some(sq_space) =
                                candidate.map(str::trim).filter(|s| !s.is_empty())
                            {
                                match resolved_embedding_space.as_deref() {
                                    None => {
                                        resolved_embedding_space = Some(sq_space.to_owned());
                                    }
                                    Some(prev) if prev != sq_space => {
                                        return Err(forbidden_error());
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                        self.verify_pinned_generation_and_hash(&sq_ctx, sq_op)?;
                        all_subgraph_spaces = merge_embedding_spaces(
                            &all_subgraph_spaces,
                            &sq_ctx.candidate_embedding_spaces,
                        );
                    }
                    ctx.embedding_space = resolved_embedding_space;
                    ctx.candidate_embedding_spaces = all_subgraph_spaces;
                }
                Some(_) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "gap.peer.subgraph_query `subqueries` must be an array",
                    ));
                }
                None => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "gap.peer.subgraph_query requires a `subqueries` array",
                    ));
                }
            }
        } else {
            ctx.candidate_embedding_spaces = shared_spaces;
            let _ = self
                .authorize_action(&peer, PeerAction::Query, &request.operation, &mut ctx)
                .await?;
            self.verify_pinned_generation_and_hash(&ctx, &request.operation)?;
        }

        let op_for_receipt = request.operation.clone();
        // Always replace raw caller `request.ctx` with the validated, credential-scrubbed context.
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        let stream = if is_subgraph_query {
            self.backend.execute_subgraph_query(&ctx, request).await?
        } else if !request.foreach.is_empty() {
            let cfg = ForeachConfig::new(self.config.max_batch_size, self.config.max_in_flight)
                .with_max_rows_per_chunk(self.config.max_rows_per_chunk);
            let backend = Arc::clone(&self.backend);
            let ctx_for_batch = ctx.clone();
            let op_name = request.operation.clone();
            let base_req = request.clone();
            let sets = request.foreach;
            let backend_calls = Arc::new(AtomicU32::new(0));
            let backend_calls_for_batch = Arc::clone(&backend_calls);

            let run = foreach(
                sets,
                cfg,
                &scope,
                move |inputs: Vec<prost_types::Struct>| {
                    let backend = Arc::clone(&backend);
                    let ctx_c = ctx_for_batch.clone();
                    let op_c = op_name.clone();
                    let base_c = base_req.clone();
                    let calls_acc = Arc::clone(&backend_calls_for_batch);
                    async move {
                        let mut converted = Vec::with_capacity(inputs.len());
                        for st in &inputs {
                            converted.push(prost_struct_to_json_map_strict(st)?);
                        }
                        let batch_res = backend
                            .execute_query_batch(&ctx_c, &op_c, &base_c, converted)
                            .await?;
                        calls_acc.fetch_add(batch_res.upstream_calls, Ordering::AcqRel);
                        let trunc = batch_res.truncated;
                        let slots: Vec<NgcResult<SlotRows>> = batch_res
                            .per_input_rows
                            .into_iter()
                            .map(|r| r.map(|rows| SlotRows::with_truncated(rows, trunc)))
                            .collect();
                        Ok(slots)
                    }
                },
            )?;
            run.with_upstream_calls(backend_calls)
                .into_bounded_query_stream(0)
        } else {
            self.backend.execute_query_single(&ctx, request).await?
        };

        if ctx.receipt_requested {
            let mut buffered: Vec<NgcResult<QueryResponse>> = Vec::new();
            let mut hasher = Blake3Hasher::new();
            let mut total_bytes: usize = 0;
            let mut stream = stream;
            let mut saw_error = false;
            while let Some(item) = stream.next().await {
                if buffered.len() >= MAX_RECEIPT_QUERY_ITEMS {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::ResourceExhausted,
                        "peer query response exceeded receipt chunk limit",
                    ));
                }
                match item {
                    Ok(resp) => {
                        let enc_len = resp.encoded_len();
                        total_bytes = total_bytes.saturating_add(enc_len);
                        if total_bytes > MAX_RECEIPT_QUERY_BYTES {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::ResourceExhausted,
                                "peer query response exceeded receipt byte limit",
                            ));
                        }
                        hash_query_chunk_into(&mut hasher, &resp);
                        buffered.push(Ok(resp));
                    }
                    Err(err) => {
                        saw_error = true;
                        buffered.push(Err(err));
                        break;
                    }
                }
            }
            if !saw_error {
                let result_hash = hex_encode(&hasher.finalize());
                if let Some(receipt) =
                    self.backend
                        .build_receipt(&ctx, &op_for_receipt, &result_hash)
                {
                    capture_outbound_peer_receipt(&receipt);
                    self.receipt_hook.record_receipt(&ctx, receipt).await?;
                }
            }
            let replayed: BoxStream<QueryResponse> = Box::pin(futures_util::stream::iter(buffered));
            return Ok(replayed);
        }
        Ok(stream)
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        self.ensure_inbound_enabled()?;

        if request.operation.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "MutateRequest.operation must not be empty",
            ));
        }
        validate_optional_struct(request.arguments.as_ref())?;

        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 1)
            .await?;
        extract_embedding_spaces_from_struct(
            request.arguments.as_ref(),
            &mut ctx.candidate_embedding_spaces,
        )?;
        let _ = self
            .authorize_action(&peer, PeerAction::Mutate, &request.operation, &mut ctx)
            .await?;
        if !request.dry_run || request.approval.is_some() {
            self.authorizer
                .verify_approval(&peer, &request, &ctx)
                .await
                .map_err(|_| forbidden_error())?;
        }
        self.verify_pinned_generation_and_hash(&ctx, &request.operation)?;

        let op_name = request.operation.clone();
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        let resp = self.backend.mutate(&ctx, request).await?;
        if ctx.receipt_requested {
            let result_hash = canonical_mutate_result_hash(&resp);
            if let Some(receipt) = self.backend.build_receipt(&ctx, &op_name, &result_hash) {
                capture_outbound_peer_receipt(&receipt);
                self.receipt_hook.record_receipt(&ctx, receipt).await?;
            }
        }
        Ok(resp)
    }

    async fn subscribe(
        &self,
        request: SubscribeRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<Event>> {
        self.ensure_inbound_enabled()?;

        if request.operation.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "SubscribeRequest.operation must not be empty",
            ));
        }
        validate_optional_struct(request.arguments.as_ref())?;

        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 1)
            .await?;
        extract_embedding_spaces_from_struct(
            request.arguments.as_ref(),
            &mut ctx.candidate_embedding_spaces,
        )?;
        let _ = self
            .authorize_action(&peer, PeerAction::Subscribe, &request.operation, &mut ctx)
            .await?;
        self.verify_pinned_generation_and_hash(&ctx, &request.operation)?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.subscribe(&ctx, request).await
    }

    async fn start_task(
        &self,
        request: StartTaskRequest,
        scope: CallScope,
    ) -> NgcResult<TaskStatus> {
        self.ensure_inbound_enabled()?;

        if request.operation.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "StartTaskRequest.operation must not be empty",
            ));
        }
        validate_optional_struct(request.message.as_ref())?;

        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 1)
            .await?;
        let _ = self
            .authorize_action(&peer, PeerAction::StartTask, &request.operation, &mut ctx)
            .await?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.start_task(&ctx, request).await
    }

    async fn get_task(&self, request: GetTaskRequest, scope: CallScope) -> NgcResult<TaskStatus> {
        if request.task_id.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "GetTaskRequest.task_id must not be empty",
            ));
        }
        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 0)
            .await?;
        let _ = self
            .authorize_action(&peer, PeerAction::GetTask, &request.task_id, &mut ctx)
            .await?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.get_task(&ctx, request).await
    }

    async fn cancel_task(
        &self,
        request: CancelTaskRequest,
        scope: CallScope,
    ) -> NgcResult<TaskStatus> {
        if request.task_id.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "CancelTaskRequest.task_id must not be empty",
            ));
        }
        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 0)
            .await?;
        let _ = self
            .authorize_action(&peer, PeerAction::CancelTask, &request.task_id, &mut ctx)
            .await?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.cancel_task(&ctx, request).await
    }

    async fn watch_task(
        &self,
        request: WatchTaskRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<TaskStatus>> {
        if request.task_id.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "WatchTaskRequest.task_id must not be empty",
            ));
        }
        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 0)
            .await?;
        let _ = self
            .authorize_action(&peer, PeerAction::WatchTask, &request.task_id, &mut ctx)
            .await?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.watch_task(&ctx, request).await
    }

    async fn sketch(&self, request: SketchRequest, scope: CallScope) -> NgcResult<SketchResponse> {
        self.ensure_inbound_enabled()?;
        validate_sketch_request(&request, self.config.max_sketch_sample_size)?;

        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 1)
            .await?;
        // NGC-052: Sketch runs exclusively under a read-only principal.
        let claimed_scopes = request
            .ctx
            .as_ref()
            .and_then(|c| c.principal.as_ref())
            .map(|p| p.scopes.as_slice())
            .unwrap_or(&[]);
        if has_non_readonly_scope(&peer.scopes) || has_non_readonly_scope(claimed_scopes) {
            return Err(forbidden_error());
        }

        extract_embedding_spaces_from_struct(
            request.arguments.as_ref(),
            &mut ctx.candidate_embedding_spaces,
        )?;
        let _ = self
            .authorize_action(&peer, PeerAction::Sketch, &request.operation, &mut ctx)
            .await?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.sketch(&ctx, request).await
    }

    async fn health(&self, request: HealthRequest, _scope: CallScope) -> NgcResult<HealthResponse> {
        self.ensure_inbound_enabled()?;
        self.backend.health(request).await
    }

    async fn explain(&self, request: QueryRequest, scope: CallScope) -> NgcResult<ExplainResponse> {
        self.ensure_inbound_enabled()?;

        if request.operation.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "QueryRequest.operation must not be empty",
            ));
        }
        validate_optional_struct(request.arguments.as_ref())?;

        let (peer, mut ctx) = self
            .authenticate_and_prepare(request.ctx.as_ref(), &scope, 0)
            .await?;
        let args_map = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        collect_embedding_spaces_with_foreach(
            &args_map,
            &request.foreach,
            &mut ctx.candidate_embedding_spaces,
        )?;
        let _ = self
            .authorize_action(&peer, PeerAction::Explain, &request.operation, &mut ctx)
            .await?;
        let mut request = request;
        request.ctx = Some(ctx.forwarded_ctx.clone());
        self.backend.explain(&ctx, request).await
    }
}
