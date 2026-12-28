//! M8 production runtime wiring for `gap-server` (`WP-M8-10`):
//! - Vault secret resolution (`ServerFileVaultAdapter`), `Vector` and `Peer` branch factories
//! - Persistent `<state_dir>` key loading (`receipt-signing.key`), SQLite audit/task/idempotency/context stores
//! - Cedar `PolicyStore` compilation, `AuditSequencerHook` + `AnchorScheduler`, `BuiltinDispatcherHook`
//! - Suspended `INPUT_REQUIRED` pipeline resumption via `Mutation.gap.decideApproval`
//! - Fail-closed `/gap/ngc/v1/*` `NgcPeerService`, startup `Sketch` verification, and `DriftMonitor`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use apollo_compiler::ast::{
    Definition as AstDefinition, OperationType as AstOperationType, Selection as AstSelection,
    Value as AstValue,
};
use apollo_compiler::executable::Selection;
use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use futures_util::StreamExt as _;
use gap_core::clock::{Clock, SystemClock};
#[allow(unused_imports)]
use gap_core::config::{
    BranchProtocol, GapConfig, PeerBranchSpec, PeerTransportKind, Profile, VectorBackendKind,
    VectorBranchSpec,
};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext};
use gap_core::cursor::CursorKey;
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode, NgcErrorInfo};
use gap_core::ids::{BranchId, BranchUid, OperationId, ProposalId, TaskId, TenantId, TenantScope};
use gap_core::joingraph::{JoinEdge, JoinGraph, JoinStatus, JoinStrategy};
use gap_core::secret::SecretString;
use gap_core::snapshot::{
    BranchDescriptor, BranchStatus, FieldCoordinate, OpKind, OperationDescriptor, SideEffectLevel,
    Snapshot, TrustTier,
};
use gap_core::traits::{BoxFuture, GraphqlRequest};
use gap_exec::connector_layer::BranchQueryError;
use gap_exec::exec::{CostSummary, GapExtensions, GraphqlError, ResponseProvenance};
use gap_exec::mutate::{
    ApprovalDecisionOutcome, ApprovalGate, ApprovalReplayGuard, MutationExecutionRequest,
    MutationExecutionResult, MutationPipeline, MutationPipelineConfig, MutationTarget,
    PendingApproval, bound_idempotency_key, canonical_args_hash,
};
use gap_exec::pipeline::{PipelineExecContext, PipelineExecutor, PipelineRuntimeDeps};
use gap_exec::response::{gql051_partial, gql051_partial_flag, pipeline_result_partial};
use gap_exec::tasks::{
    GapqlStepRunner, SubmitTaskInput, TaskEngine, TaskEngineConfig, TaskErrorView, TaskFuture,
    TaskListFilter, TaskStatePayload, TaskStatus, TaskStepApprovalRequest,
    TaskStepBranchBindingRecord, TaskStepExecutionOutcome, TaskStepRuntimeRecord, TaskStepSnapshot,
    TaskStepSpec, TaskStepTaintRecord, TaskStrategy,
};
use gap_exec::{ConnectorRegistry, ConnectorRegistryHandle, ExecResponse};
use gap_ingest::drift::{
    DescribePoller, DriftError, DriftKind, DriftMonitor, DriftPollConfig, MonitoredBranchConfig,
    ProposalEmissionContext, SignatureProbeResult, SignatureProber,
    classify::pin_connector_description,
};
use gap_ingest::gates::join_verify::{
    G4Thresholds, JoinSketchContext, JoinVerificationStatus, PeerJoinProposalContext,
    PeerJoinVerificationRequest, SketchClient, verify_peer_join_with_sketch,
};
use gap_ingest::proposals::graphql::{
    DecideProposalInput, decide_proposal_graphql, proposals_graphql, propose_source_graphql,
};
use gap_ingest::proposals::service::{ProposalService, parse_protocol, parse_trust_tier};
use gap_ingest::proposals::types::{
    AdminCaller, ApprovalDecision, ApprovalPolicyConfig, ProposalFilter, ProposalStatus,
    ProposeSourceInput,
};
use gap_mcp::inbound::{TaskBackend, TaskBackendResponse, TaskDecision};
#[allow(unused_imports)]
use gap_net::TlsClientConfig;
#[cfg(feature = "adapter-peer")]
use gap_ngc_peer::config::PeerConnectorConfig;
#[cfg(feature = "adapter-peer")]
use gap_ngc_peer::connector::PeerConnector;
#[cfg(feature = "adapter-peer")]
use gap_ngc_peer::security::{EgressStsTransport, PeerMtlsMaterial, PeerTokenExchanger};
#[cfg(feature = "adapter-peer")]
use gap_ngc_peer::transport::{GrpcPeerTransport, HttpPeerTransport, PeerTransport as _};
#[allow(unused_imports)]
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::core::ServerConfig as SdkServerConfig;
use gap_ngc_sdk::error::prost_struct_to_json_map_strict;
use gap_ngc_sdk::foreach::ForeachCollector;
#[allow(unused_imports)]
use gap_ngc_sdk::grpc::GrpcClient;
use gap_ngc_sdk::peer::{
    AuthenticatedPeer, GapPeerReceipt, HDR_PEER_RECEIPT, HDR_REQUEST_PEER_RECEIPT,
    InboundPeerContext, NgcPeerBackend, NgcPeerConfig, NgcPeerService, PeerAction, PeerAuthInput,
    PeerAuthzDecision, PeerBatchQueryResult, PeerIdentityVerifier, PeerPolicyAuthorizer,
    PeerReceiptHook,
};
#[cfg(feature = "adapter-vector")]
use gap_ngc_vector::backend::{ChromaBackend, PgVectorBackend, QdrantBackend, VectorBackend};
#[cfg(feature = "adapter-vector")]
use gap_ngc_vector::config::VectorConfig;
#[cfg(feature = "adapter-vector")]
use gap_ngc_vector::connector::VectorConnector;
#[allow(unused_imports)]
use gap_proto::ngc::v1::{
    ApprovalProof, DescribeRequest, DescribeResponse, ExplainResponse, HealthRequest,
    HealthResponse, MutateRequest, MutateResponse, QueryRequest, QueryResponse, SketchRequest,
    SketchResponse,
};
use gap_ql::ValidatedOperation;
use gap_sec::audit::anchor::{ANCHOR_V2_FORMAT, AnchorProof, AnchorScheduler, AuditAnchorV2};
use gap_sec::audit::merkle::MerkleInclusionProof;
use gap_sec::audit::receipt::{PendingReceipt, UnsignedExecutionReceipt, sign_execution_receipt};
use gap_sec::authz::{
    AuthzAction, AuthzContext, CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, DecisionKind,
    DecisionLogEntry, DecisionLogger, PolicyStore, ResourceAttributes, ResourceKind,
};
use gap_sec::crypto::{Ed25519SigningKey, base64_encode, blake3_hash, ct_eq, hex_encode};
use gap_sec::session_risk::{
    ActionRiskContribution, PipelineStepRiskInput, SessionRiskTracker, derive_fallback_context_id,
};
use gap_sec::vault::{
    EnvVault, FileVault, SecretBytes as VaultSecretBytes, SecretString as VaultSecretString, Vault,
    VaultError,
};
use gap_snapshot::publisher::{PublishOptions, PublisherActor, PublisherConfig};
use gap_snapshot::{
    BranchInput, ComposedJoinDirective, Composition, ElementIndexBuildConfig, PeerOriginMetadata,
    SnapshotBuilder, SnapshotHandle, compose_with_active_joins,
};
use gap_store::audit::sequencer::{
    AuditSequencerConfig, NonBlockingAuditSequencer, ReceiptCompletionHandle,
};
use gap_store::audit::{AuditChain, AuditEntry, StoredAnchorV2};
use gap_store::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL_MS, IdempotencyOutcome, IdempotencyStatus, SqliteIdempotencyStore,
};
use gap_store::sqlite::{Durability, SqliteConfig, SqliteContextStore};
use gap_store::store::ContextStore;
use gap_store::tasks::{SqliteTaskStore, TaskStore, TaskTransitionRequest};
use gap_store::types::{Caller, Direction, TraverseQuery, TraverseStrategy};
use gap_transport::config::ReceiptRuntimeConfig;
use gap_transport::pipeline::build_transport_error_response;
use gap_transport::{
    AsyncReceiptSpec, AuditRecordMeta, AuditSequencerHook, BuiltinDispatcherHook,
    BuiltinExecRequest, PeerInboundHandler, TransportEngine,
};
use serde_json::{Map, Value, json};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
#[allow(unused_imports)]
use tonic::transport::Channel;
use tower::ServiceExt as _;

#[cfg(test)]
use crate::assemble::wrap_connector;
#[allow(unused_imports)]
use crate::assemble::{
    AssembleError, BranchBuildError, BranchRuntime, ServerConfigError, ServerFile,
    wrap_connector_with_redactor,
};

mod a2a_wiring;
mod audit_and_policy;
mod branches_v12;
mod builtin_dispatch;
mod builtin_tasks;
mod discovery_and_parsers;
mod peer_inbound;
mod sketch_and_drift;
mod step_runner;
mod task_policy;
mod task_provenance;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
mod vault_and_branches;

pub use a2a_wiring::{
    A2aTextAgentHandler, ConnectorDelegatedStepClient, DynA2aTaskBackend, GapNetA2aTransport,
    InProcessTaskTransport, ServerA2aTaskBackend, ServerFleetAuthorizer,
    ServerFleetRuntimeProvider, TaskStepTransport, build_a2a_facade_config,
    build_default_a2a_branch, build_runtime_profile,
};
pub use audit_and_policy::{
    ServerAuditSequencerHook, TracingDecisionLogger, load_auto_approve_policies, load_policy_store,
};
pub use branches_v12::{
    build_default_browser_branch, build_default_cli_branch, build_default_code_branch,
    build_default_computer_branch, build_default_docs_branch, build_default_graphql_branch,
    build_default_grpc_branch, build_default_lsp_branch, build_default_media_branch,
    build_default_ndc_branch, build_default_olap_branch, build_default_sql_branch,
    build_default_surreal_branch,
};
pub use builtin_dispatch::ServerBuiltinDispatcher;
pub use peer_inbound::{ServerPeerInboundHandler, build_peer_inbound_handler};
pub use sketch_and_drift::{
    spawn_drift_monitor, spawn_drift_monitor_with_config, verify_proposed_peer_joins_at_startup,
    verify_proposed_peer_joins_at_startup_with_config,
};
pub use step_runner::{GatewayGapqlStepRunner, TaskStepRuntimeTracker};
pub(crate) use vault_and_branches::load_approval_verifying_key;
pub use vault_and_branches::{
    ServerFileVaultAdapter, build_default_peer_branch, build_default_vector_branch,
    load_or_create_approval_signing_key, load_or_create_signing_key, resolve_state_dir,
    resolve_vault_reference,
};

#[allow(unused_imports)]
use a2a_wiring::*;
#[allow(unused_imports)]
use audit_and_policy::*;
#[allow(unused_imports)]
use builtin_dispatch::*;
#[allow(unused_imports)]
use builtin_tasks::*;
#[allow(unused_imports)]
use discovery_and_parsers::*;
#[allow(unused_imports)]
use peer_inbound::*;
#[allow(unused_imports)]
use sketch_and_drift::*;
#[allow(unused_imports)]
use step_runner::*;
#[allow(unused_imports)]
use task_policy::*;
#[allow(unused_imports)]
use task_provenance::*;
#[allow(unused_imports)]
use vault_and_branches::*;

/// Bundled M8 persistent stores, keys, hooks, and runtime wiring produced during [`crate::assemble::assemble`].
pub struct M8RuntimeBundle {
    /// Serialized snapshot publisher holding the wait-free [`SnapshotHandle`].
    pub publisher: Arc<PublisherActor>,
    /// Deferred slot set once [`TransportEngine`] is constructed.
    pub engine_slot: Arc<OnceLock<Arc<TransportEngine>>>,
    /// Shared Cedar [`PolicyStore`].
    pub policy_store: Option<Arc<PolicyStore>>,
    /// Shared Rule-of-Two [`SessionRiskTracker`].
    pub session_risk: Arc<SessionRiskTracker>,
    /// Shared [`DecisionLogger`].
    pub decision_logger: Option<Arc<dyn DecisionLogger>>,
    /// Shared [`PipelineRuntimeDeps`].
    pub pipeline_deps: PipelineRuntimeDeps,
    /// Shared [`ReceiptRuntimeConfig`].
    pub receipt_config: ReceiptRuntimeConfig,
    /// Shared [`AuditSequencerHook`].
    pub audit_sequencer: Arc<dyn AuditSequencerHook>,
    /// Shared [`ProposalService`].
    pub proposal_service: Arc<ProposalService>,
    /// Shared [`BuiltinDispatcherHook`] + [`TaskBackend`].
    pub builtin_dispatcher: Arc<ServerBuiltinDispatcher>,
    /// Wait-free `ArcSwap` handle for hot-swapping branch clients (`FED-014`, `INV-02`).
    pub registry_handle: Arc<ConnectorRegistryHandle>,
    /// Hot-swappable delegated task step client map (`FED-014`, `CMP-024`).
    pub delegated_clients: Arc<ConnectorDelegatedStepClient>,
    /// Shared durable [`TaskEngine`] coordinating GAP-QL and delegated steps (`RUN-080`..`CMP-024`).
    pub task_engine: Arc<TaskEngine>,
    /// Shared [`PeerInboundHandler`].
    pub peer_inbound: Arc<dyn PeerInboundHandler>,
    /// Background `DriftMonitor` keep-alive handle.
    pub drift_handle: Box<dyn Send + Sync + 'static>,
    /// Derived tenant privacy salt (`REC-008`).
    pub tenant_salt: [u8; 32],
}

/// Initializes all M8 persistent stores, keys, Cedar policy store, `PublisherActor`, `TaskEngine`,
/// `ProposalService`, `AuditSequencerHook`, `BuiltinDispatcherHook`, and `PeerInboundHandler`.
///
/// # Errors
///
/// Returns [`AssembleError`] if signing key creation, policy compilation, or SQLite store opening fails.
pub fn init_m8_runtime_bundle(
    server_file: &ServerFile,
    initial_snapshot: Snapshot,
    registry: Arc<ConnectorRegistry>,
    branch_inputs: &[BranchInput],
    pending_joins: &[ComposedJoinDirective],
) -> Result<M8RuntimeBundle, AssembleError> {
    init_m8_runtime_bundle_with_task_clients(
        server_file,
        initial_snapshot,
        registry,
        branch_inputs,
        pending_joins,
        BTreeMap::new(),
    )
}

/// Initializes all M8 persistent stores, keys, Cedar policy store, `PublisherActor`, `TaskEngine`
/// (with registered [`GrpcClient`] handles for delegated steps), `ProposalService`,
/// `AuditSequencerHook`, `BuiltinDispatcherHook`, and `PeerInboundHandler`.
///
/// # Errors
///
/// Returns [`AssembleError`] if signing key creation, policy compilation, or SQLite store opening fails.
pub fn init_m8_runtime_bundle_with_task_clients(
    server_file: &ServerFile,
    initial_snapshot: Snapshot,
    registry: Arc<ConnectorRegistry>,
    branch_inputs: &[BranchInput],
    pending_joins: &[ComposedJoinDirective],
    task_clients: BTreeMap<String, gap_ngc_sdk::grpc::GrpcClient>,
) -> Result<M8RuntimeBundle, AssembleError> {
    init_m8_runtime_bundle_with_options(
        server_file,
        initial_snapshot,
        registry,
        branch_inputs,
        pending_joins,
        task_clients,
        None,
    )
}

/// Initializes all M8 persistent stores, keys, Cedar policy store (or an explicit in-memory
/// override), `PublisherActor`, `TaskEngine`, `ProposalService`, `AuditSequencerHook`,
/// `BuiltinDispatcherHook`, and `PeerInboundHandler` (`FED-013`).
///
/// # Errors
///
/// Returns [`AssembleError`] if signing key creation, policy compilation, or SQLite store opening fails.
pub fn init_m8_runtime_bundle_with_options(
    server_file: &ServerFile,
    initial_snapshot: Snapshot,
    registry: Arc<ConnectorRegistry>,
    branch_inputs: &[BranchInput],
    pending_joins: &[ComposedJoinDirective],
    task_clients: BTreeMap<String, gap_ngc_sdk::grpc::GrpcClient>,
    policy_store_override: Option<Arc<PolicyStore>>,
) -> Result<M8RuntimeBundle, AssembleError> {
    let task_transports: BTreeMap<String, Arc<dyn TaskStepTransport>> = task_clients
        .into_iter()
        .map(|(k, v)| (k, Arc::new(v) as Arc<dyn TaskStepTransport>))
        .collect();
    init_m8_runtime_bundle_with_dynamic(
        server_file,
        initial_snapshot,
        Arc::new(ConnectorRegistryHandle::new(registry)),
        branch_inputs,
        pending_joins,
        task_transports,
        policy_store_override,
    )
}

/// Initializes all M8 persistent stores, keys, policy store, `PublisherActor`, `TaskEngine`,
/// and wait-free dynamic mesh handles (`FED-013`, `FED-014`).
///
/// # Errors
///
/// Returns [`AssembleError`] if signing key creation, policy compilation, or SQLite store opening fails.
pub fn init_m8_runtime_bundle_with_dynamic(
    server_file: &ServerFile,
    mut initial_snapshot: Snapshot,
    registry_handle: Arc<ConnectorRegistryHandle>,
    branch_inputs: &[BranchInput],
    pending_joins: &[ComposedJoinDirective],
    task_transports: BTreeMap<String, Arc<dyn TaskStepTransport>>,
    policy_store_override: Option<Arc<PolicyStore>>,
) -> Result<M8RuntimeBundle, AssembleError> {
    let cfg = server_file.config();
    let state_dir = resolve_state_dir(server_file);
    let (signing_key, approval_signing_key, tenant_salt) =
        load_or_create_approval_signing_key_with_receipt(server_file, &state_dir)?;
    let verifying_key = approval_signing_key.verifying_key().ok();

    let policy_store = match policy_store_override {
        Some(ps) => Some(ps),
        None => load_policy_store(server_file)?,
    };
    if let Some(ref ps) = policy_store {
        initial_snapshot.policy_version = ps.pin().policy_version_u64();
    }
    let decision_logger: Option<Arc<dyn DecisionLogger>> = Some(Arc::new(TracingDecisionLogger));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let session_risk = Arc::new(SessionRiskTracker::with_clock(
        gap_sec::session_risk::SessionRiskConfig::default(),
        Arc::clone(&clock),
    ));

    let mut audit_cfg = AuditSequencerConfig::file(state_dir.join("audit.db"));
    audit_cfg.sync_read_receipts = cfg.audit.sync_read_receipts;
    audit_cfg.sync_receipt_queue_capacity = cfg.storage.blocking_queue_capacity.max(1);
    audit_cfg.wait_strategy = cfg.server.runtime.wait_strategy;
    let audit_sequencer_raw = Arc::new(
        NonBlockingAuditSequencer::open_with_clock(audit_cfg, Arc::clone(&clock)).map_err(
            |err| {
                AssembleError::Config(ServerConfigError::BranchFile {
                    field_path: "storage.sqlite_path".to_owned(),
                    resolved_path: state_dir.join("audit.db").display().to_string(),
                    reason: err.to_string(),
                })
            },
        )?,
    );
    let secret_redactor = Arc::clone(server_file.secret_redactor());
    let audit_hook: Arc<dyn AuditSequencerHook> = Arc::new(
        ServerAuditSequencerHook::new(
            Arc::clone(&audit_sequencer_raw),
            Arc::clone(&clock),
            cfg.audit.anchor_interval_secs.max(1),
        )
        .with_secret_redactor(Arc::clone(&secret_redactor)),
    );

    let task_store: Arc<dyn TaskStore> = Arc::new(
        SqliteTaskStore::open(state_dir.join("tasks.db")).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "storage.sqlite_path".to_owned(),
                resolved_path: state_dir.join("tasks.db").display().to_string(),
                reason: err.to_string(),
            })
        })?,
    );
    let idempotency_store: Arc<dyn gap_store::idempotency::IdempotencyStore> = Arc::new(
        SqliteIdempotencyStore::open(state_dir.join("idempotency.db")).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "storage.sqlite_path".to_owned(),
                resolved_path: state_dir.join("idempotency.db").display().to_string(),
                reason: err.to_string(),
            })
        })?,
    );
    let mut ctx_sqlite_cfg = SqliteConfig::new(state_dir.join("context.db"));
    ctx_sqlite_cfg.durability = Durability::Full;
    let context_store: Arc<dyn ContextStore> = Arc::new(
        SqliteContextStore::open(ctx_sqlite_cfg, Arc::clone(&clock)).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "storage.sqlite_path".to_owned(),
                resolved_path: state_dir.join("context.db").display().to_string(),
                reason: err.to_string(),
            })
        })?,
    );

    let approval_gate = Arc::new(ApprovalGate::new(
        Arc::clone(&task_store),
        Arc::clone(&clock),
        approval_signing_key,
    ));
    let approval_replay_guard = Arc::new(ApprovalReplayGuard::new());

    let cursor_key = CursorKey::from_array(tenant_salt);
    let proposal_service = Arc::new(ProposalService::new(
        Arc::clone(&context_store),
        audit_sequencer_raw.clone(),
        Arc::clone(&clock),
        ApprovalPolicyConfig::default(),
        cursor_key,
    ));

    let publisher = Arc::new(PublisherActor::new(
        initial_snapshot.clone(),
        PublisherConfig::default(),
    ));
    let engine_slot = Arc::new(OnceLock::new());
    let task_runtime_tracker = Arc::new(TaskStepRuntimeTracker::default());
    let gapql_runner = Arc::new(
        GatewayGapqlStepRunner::new(Arc::clone(&engine_slot), publisher.handle())
            .with_runtime_tracker(Arc::clone(&task_runtime_tracker)),
    );
    let delegated_clients = Arc::new(ConnectorDelegatedStepClient::from_transports(
        task_transports,
    ));
    let task_engine = Arc::new(
        TaskEngine::new(Arc::clone(&task_store), TaskEngineConfig::default())
            .with_clock(Arc::clone(&clock))
            .with_gapql_runner(gapql_runner)
            .with_delegated_client(
                Arc::clone(&delegated_clients) as Arc<dyn gap_exec::tasks::DelegatedStepClient>
            )
            .with_idempotency_store(Arc::clone(&idempotency_store)),
    );

    let issuer = cfg
        .audit
        .issuer
        .clone()
        .unwrap_or_else(|| "did:web:gateway.local".to_owned());
    let key_id = cfg
        .audit
        .key_id
        .clone()
        .unwrap_or_else(|| "gw-ed25519-1".to_owned());
    let verification_method = format!("{issuer}#{key_id}");

    let receipts_enabled = cfg.audit.receipts_enabled;
    let receipt_config = ReceiptRuntimeConfig {
        receipts_enabled,
        signing_key: receipts_enabled.then(|| signing_key.clone()),
        key_id,
        issuer,
        verification_method,
        sync_read_receipts: cfg.audit.sync_read_receipts,
        anchor_v2_enabled: cfg.audit.anchor_v2_enabled,
        anchor_interval_secs: cfg.audit.anchor_interval_secs,
        pseudonymous_chain_id: cfg.audit.pseudonymous_chain_id,
        tenant_salt,
        four_eyes_mutations: cfg.security.four_eyes_approval,
        allow_per_key_fallback: cfg.limits.allow_per_key_fallback,
    };

    let initial_registry = registry_handle.current();
    let mut pipeline_deps = PipelineRuntimeDeps::new(Arc::clone(&initial_registry));
    pipeline_deps.clock = Arc::clone(&clock);
    pipeline_deps.secret_redactor = Arc::clone(&secret_redactor);
    pipeline_deps.policy = policy_store.as_ref().map(|ps| ps.pin());
    pipeline_deps.auto_approve_policies = load_auto_approve_policies(server_file)?;
    pipeline_deps.decision_logger = decision_logger.clone();
    pipeline_deps.session_risk = Some(Arc::clone(&session_risk));
    pipeline_deps.context_store = Some(Arc::clone(&context_store));
    pipeline_deps.idempotency = Some(Arc::clone(&idempotency_store));
    pipeline_deps.audit = Some(audit_sequencer_raw);
    pipeline_deps.approval_gate = Some(Arc::clone(&approval_gate));
    pipeline_deps.approval_replay_guard = Arc::clone(&approval_replay_guard);
    pipeline_deps.receipt_signing_key = receipts_enabled.then(|| signing_key.clone());

    let builtin_dispatcher = Arc::new(
        ServerBuiltinDispatcher::new(
            Arc::clone(&task_engine),
            task_store,
            Some(approval_gate),
            Arc::clone(&proposal_service),
            context_store,
            Arc::clone(&publisher),
            cfg.clone(),
            branch_inputs.to_vec(),
            pending_joins.to_vec(),
            pipeline_deps.clone(),
            policy_store.clone(),
            receipt_config.clone(),
            Some(Arc::clone(&audit_hook)),
            Arc::clone(&clock),
            Arc::clone(&engine_slot),
        )
        .with_runtime_tracker(task_runtime_tracker),
    );
    let peer_parts = build_peer_connector_parts_map(server_file, &initial_snapshot);
    let peer_inbound = build_peer_inbound_handler_with_parts(
        cfg,
        publisher.handle(),
        Arc::clone(&registry_handle),
        policy_store.clone(),
        receipts_enabled.then_some(signing_key),
        verifying_key,
        approval_replay_guard,
        Some(Arc::clone(&audit_hook)),
        decision_logger.clone(),
        branch_inputs.to_vec(),
        peer_parts,
        Arc::clone(&secret_redactor),
    );
    let env_map = server_file.env_overrides_clone();
    let drift_handle = spawn_drift_monitor_with_config(
        Some(server_file),
        &initial_snapshot,
        branch_inputs,
        initial_registry,
        Arc::clone(&publisher),
        Arc::clone(&proposal_service),
        cfg.gateway.default_tenant.scope(),
        cfg.profile,
        env_map.as_ref(),
        clock,
    );

    let _ = oneshot::channel::<()>();

    Ok(M8RuntimeBundle {
        publisher,
        engine_slot,
        policy_store,
        session_risk,
        decision_logger,
        pipeline_deps,
        receipt_config,
        audit_sequencer: audit_hook,
        proposal_service,
        builtin_dispatcher,
        registry_handle,
        delegated_clients,
        task_engine,
        peer_inbound,
        drift_handle,
        tenant_salt,
    })
}

fn build_peer_origins(
    branch_inputs: &[BranchInput],
    composition: &Composition,
) -> BTreeMap<OperationId, PeerOriginMetadata> {
    let mut out = BTreeMap::new();
    let inputs_by_uid: BTreeMap<BranchUid, &BranchInput> =
        branch_inputs.iter().map(|bi| (bi.uid, bi)).collect();

    for bd in &composition.branches {
        let Some(bi) = inputs_by_uid.get(&bd.uid) else {
            continue;
        };
        for op_desc in &bd.operations {
            let local_name = op_desc.id.name();
            let full_name = op_desc.id.as_str();
            let proto_op = bi.description.operations.iter().find(|o| {
                o.name == full_name
                    || o.name == local_name
                    || o.annotations
                        .get("gap.peer.remote_operation")
                        .is_some_and(|r| {
                            let r_san = r.replace('.', "_");
                            r == local_name
                                || r_san == local_name
                                || full_name.ends_with(&format!("_{r}"))
                                || full_name.ends_with(&format!("_{r_san}"))
                        })
            });
            if let Some(po) = proto_op
                && (po.annotations.contains_key("gap.peer.node_id")
                    || po.annotations.contains_key("gap.peer.branch_id"))
            {
                let meta = PeerOriginMetadata {
                    node_id: po
                        .annotations
                        .get("gap.peer.node_id")
                        .cloned()
                        .unwrap_or_default(),
                    branch_id: po
                        .annotations
                        .get("gap.peer.branch_id")
                        .cloned()
                        .unwrap_or_default(),
                    spec_hash: po
                        .annotations
                        .get("gap.peer.spec_hash")
                        .cloned()
                        .unwrap_or_else(|| hex_encode(&bd.spec_hash)),
                    desc_hash: po
                        .annotations
                        .get("gap.peer.desc_hash")
                        .cloned()
                        .unwrap_or_else(|| hex_encode(&op_desc.desc_hash)),
                    remote_operation: po
                        .annotations
                        .get("gap.peer.remote_operation")
                        .cloned()
                        .unwrap_or_else(|| local_name.to_owned()),
                    embedding_owner: po.annotations.get("gap.vector.embedding_owner").cloned(),
                };
                out.insert(op_desc.id.clone(), meta);
            }
        }
    }
    out
}

/// Composes [`SnapshotBuilder`] with [`ElementIndexBuildConfig`], active [`JoinGraph`], and
/// [`PeerOriginMetadata`] (`FED-004`, `INV-05`, `INV-06`).
#[must_use]
pub fn build_indexed_snapshot(
    base_snapshot: &Snapshot,
    composition: Composition,
    joins: JoinGraph,
    branch_inputs: &[BranchInput],
    cfg: &GapConfig,
) -> Snapshot {
    build_indexed_snapshot_with_embeddings(
        base_snapshot,
        composition,
        joins,
        branch_inputs,
        cfg,
        None,
        None,
    )
}

/// Composes [`SnapshotBuilder`] with [`ElementIndexBuildConfig`], active [`JoinGraph`],
/// [`PeerOriginMetadata`], and optional precomputed dense embeddings (`FED-004`, `RTE-002`,
/// `RTE-008`, `ING-039`, `INV-05`, `INV-06`).
#[must_use]
pub fn build_indexed_snapshot_with_embeddings(
    base_snapshot: &Snapshot,
    composition: Composition,
    joins: JoinGraph,
    branch_inputs: &[BranchInput],
    cfg: &GapConfig,
    embedding_model_id: Option<String>,
    precomputed_embeddings: Option<BTreeMap<String, Vec<f32>>>,
) -> Snapshot {
    let mut index_cfg = ElementIndexBuildConfig {
        tenant: cfg.gateway.default_tenant.clone(),
        ..Default::default()
    };
    let peer_origins = build_peer_origins(branch_inputs, &composition);
    let builder = SnapshotBuilder::new(base_snapshot, composition)
        .builder("gap-server")
        .with_joins(joins);
    match (embedding_model_id, precomputed_embeddings) {
        (Some(model_id), Some(vectors)) if !vectors.is_empty() => {
            index_cfg.index_config.embedding_model_id = Some(model_id);
            builder
                .with_auto_index_origins_and_embeddings(index_cfg, peer_origins, vectors)
                .build()
        }
        _ => builder
            .with_auto_index_and_origins(index_cfg, peer_origins)
            .build(),
    }
}
