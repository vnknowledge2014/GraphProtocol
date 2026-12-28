//! Embeddable in-process GAP child/master gateway SDK (`FED-013`, `NGC-030`).
//!
//! Provides [`EmbeddedGatewayBuilder`] and [`EmbeddedGateway`] so Rust host applications
//! can embed a full GAP node (`Axum` router or standalone TCP/HTTP listener) without requiring a
//! config file on disk or separate CLI process, while preserving every M8 security invariant
//! (`INV-01`..`INV-20`, Cedar authorization, tenant isolation, and fail-closed peer inbound).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::{Extension, Router};
use gap_a2a::inbound::{A2aTaskBackend, FleetRuntimeProvider};
use gap_core::config::{
    BranchAuthSpec, BranchProtocol, BranchSpec, ConfigError, GapConfig, McpBranchSpec,
    McpTransportKind,
};
use gap_core::context::RequestContext;
use gap_core::decision::{DecideBatchRequest, DecisionBatchView, DecisionEvaluationService};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{BranchId, BranchUid};
use gap_core::snapshot::{OpKind, TrustTier};
use gap_core::traits::{BoxFuture, GraphqlEngine, GraphqlRequest, GraphqlResponse};
use gap_core::transport_mode::{
    ATTR_TRANSPORT_ORIGIN, HttpServerModeConfig, LocalIpcModeConfig, OfflineLanModeConfig,
    TransportModesConfig, TransportOrigin,
};
use gap_ngc_sdk::connector::Connector;
use gap_ql::EmptyPersistedStore;
use gap_sec::authz::{CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, PolicyStore};
use gap_sec::vault::Redactor;
use gap_snapshot::{CompositionWarning, SnapshotCache};
use tokio::net::TcpListener;

use crate::assemble::{
    AssembleError, AssembleExtras, Assembled, BranchBuildError, BranchFactory, BranchRuntime,
    DefaultBranchFactory, ServerConfigError, ServerFile, SnapshotCacheBootstrapStatus,
    assemble_with_embedders_persisted_store_and_extras, wrap_in_process_connector_with_redactor,
};
use crate::embed_wiring::{EmbedWiringError, build_configured_embedders};
use crate::run::{RunError, serve_http_arc};
use crate::runtime_m8::A2aTextAgentHandler;
use crate::transport_controller::{
    TransportControllerError, TransportModeController, TransportModesStatusSnapshot,
};
use crate::wiring_s1::S1BackendMode;

type DynConnectorFactory = Box<
    dyn for<'a> FnOnce(
            &'a BranchId,
            &'a Arc<Redactor>,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>>
        + Send,
>;

enum BuilderSource {
    Config(Box<GapConfig>),
    ServerFile(Box<ServerFile>),
}

struct CompositeBranchFactory {
    connectors: Mutex<HashMap<BranchId, DynConnectorFactory>>,
}

impl CompositeBranchFactory {
    fn new(connectors: HashMap<BranchId, DynConnectorFactory>) -> Self {
        Self {
            connectors: Mutex::new(connectors),
        }
    }
}

impl BranchFactory for CompositeBranchFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        branch_index: usize,
        branch: &'a BranchSpec,
        uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        Box::pin(async move {
            let maybe_factory = match self.connectors.lock() {
                Ok(mut guard) => guard.remove(&branch.id),
                Err(_) => {
                    return Err(BranchBuildError::ConnectorInit {
                        branch_id: branch.id.clone(),
                        reason: "embedded connector registry lock poisoned".to_owned(),
                    });
                }
            };
            if let Some(factory) = maybe_factory {
                return factory(&branch.id, server_file.secret_redactor()).await;
            }
            DefaultBranchFactory
                .build_branch(server_file, branch_index, branch, uid)
                .await
        })
    }
}

fn upsert_branch_spec(branches: &mut Vec<BranchSpec>, spec: BranchSpec) {
    if let Some(existing) = branches.iter_mut().find(|b| b.id == spec.id) {
        *existing = spec;
    } else {
        branches.push(spec);
    }
}

fn embedded_branch_spec(id: BranchId, trust: TrustTier) -> BranchSpec {
    BranchSpec {
        id,
        protocol: BranchProtocol::Mcp,
        trust: Some(trust),
        uid: None,
        openapi: None,
        mcp: Some(McpBranchSpec {
            transport: McpTransportKind::Http,
            url: Some("https://embedded.local/mcp".to_owned()),
            command: None,
            args: Vec::new(),
            sha256: None,
            allow_insecure: false,
            auth: BranchAuthSpec::default(),
        }),
        a2a: None,
        vector: None,
        peer: None,
        graphql: None,
        sql: None,
        grpc: None,
        cli: None,
        code: None,
        ndc: None,
        olap: None,
        surreal: None,
        browser: None,
        computer: None,
        lsp: None,
        docs: None,
        media: None,
    }
}

fn make_connector_factory<C: Connector + 'static>(connector: C) -> DynConnectorFactory {
    Box::new(move |branch_id, redactor| {
        Box::pin(wrap_in_process_connector_with_redactor(
            branch_id, connector, redactor,
        ))
    })
}

/// Fluent builder for constructing an in-process [`EmbeddedGateway`] (`FED-013`).
pub struct EmbeddedGatewayBuilder {
    source: BuilderSource,
    base_dir: Option<PathBuf>,
    sqlite_path: Option<PathBuf>,
    env_overrides: BTreeMap<String, String>,
    connectors: HashMap<BranchId, DynConnectorFactory>,
    pending_branches: Vec<BranchSpec>,
    peer_inbound_enabled: Option<bool>,
    peer_inbound_require_mtls: Option<bool>,
    a2a_backend: Option<Arc<dyn A2aTaskBackend>>,
    a2a_text_agent: Option<Arc<dyn A2aTextAgentHandler>>,
    a2a_base_url: Option<String>,
    a2a_fleet_provider: Option<Arc<dyn FleetRuntimeProvider>>,
    decision_service: Option<Arc<dyn DecisionEvaluationService>>,
    s1_mode: Option<S1BackendMode>,
    policy_sources: Vec<String>,
    policy_store: Option<Arc<PolicyStore>>,
}

impl fmt::Debug for EmbeddedGatewayBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedGatewayBuilder")
            .field("base_dir", &self.base_dir)
            .field("sqlite_path", &self.sqlite_path)
            .field("connector_count", &self.connectors.len())
            .field("peer_inbound_enabled", &self.peer_inbound_enabled)
            .field("peer_inbound_require_mtls", &self.peer_inbound_require_mtls)
            .field("has_a2a_backend", &self.a2a_backend.is_some())
            .field("has_a2a_text_agent", &self.a2a_text_agent.is_some())
            .field("a2a_base_url", &self.a2a_base_url)
            .field("has_decision_service", &self.decision_service.is_some())
            .field("has_policy_store", &self.policy_store.is_some())
            .finish_non_exhaustive()
    }
}

impl EmbeddedGatewayBuilder {
    /// Starts a builder from an in-memory [`GapConfig`] (`FED-013`).
    #[must_use]
    pub fn from_config(config: GapConfig) -> Self {
        Self {
            source: BuilderSource::Config(Box::new(config)),
            base_dir: None,
            sqlite_path: None,
            env_overrides: BTreeMap::new(),
            connectors: HashMap::new(),
            pending_branches: Vec::new(),
            peer_inbound_enabled: None,
            peer_inbound_require_mtls: None,
            a2a_backend: None,
            a2a_text_agent: None,
            a2a_base_url: None,
            a2a_fleet_provider: None,
            decision_service: None,
            s1_mode: None,
            policy_sources: Vec::new(),
            policy_store: None,
        }
    }

    /// Starts a builder from an already loaded [`ServerFile`] (`FED-013`).
    #[must_use]
    pub fn from_server_file(server_file: ServerFile) -> Self {
        Self {
            source: BuilderSource::ServerFile(Box::new(server_file)),
            base_dir: None,
            sqlite_path: None,
            env_overrides: BTreeMap::new(),
            connectors: HashMap::new(),
            pending_branches: Vec::new(),
            peer_inbound_enabled: None,
            peer_inbound_require_mtls: None,
            a2a_backend: None,
            a2a_text_agent: None,
            a2a_base_url: None,
            a2a_fleet_provider: None,
            decision_service: None,
            s1_mode: None,
            policy_sources: Vec::new(),
            policy_store: None,
        }
    }

    /// Overrides the base directory used for resolving relative state paths and local specs.
    #[must_use]
    pub fn with_base_dir(mut self, base_dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(base_dir.into());
        self
    }

    /// Overrides `[storage].sqlite_path` to isolate runtime SQLite databases per embedded node.
    #[must_use]
    pub fn with_sqlite_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.sqlite_path = Some(path.into());
        self
    }

    /// Adds an explicit `env://` secret override without mutating process environment variables
    /// (`INV-15`).
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_overrides.insert(key.into(), value.into());
        self
    }

    /// Registers an in-process NGC [`Connector`] under slug `id` and `trust` (`FED-013`).
    ///
    /// # Errors
    ///
    /// Returns [`ServerConfigError`] if `id` is not a valid GAP branch slug.
    pub fn with_branch<C: Connector + 'static>(
        mut self,
        id: impl AsRef<str>,
        trust: TrustTier,
        connector: C,
    ) -> Result<Self, ServerConfigError> {
        let branch_id = BranchId::new(id.as_ref()).map_err(|err| {
            ServerConfigError::Config(ConfigError::InvalidEntry {
                path: "branches[].id".to_owned(),
                reason: err.to_string(),
            })
        })?;
        let spec = embedded_branch_spec(branch_id.clone(), trust);
        self.connectors
            .insert(branch_id, make_connector_factory(connector));
        upsert_branch_spec(&mut self.pending_branches, spec);
        Ok(self)
    }

    /// Registers an in-process NGC [`Connector`] paired with a caller-supplied [`BranchSpec`]
    /// (`FED-013`).
    #[must_use]
    pub fn with_branch_config<C: Connector + 'static>(
        mut self,
        spec: BranchSpec,
        connector: C,
    ) -> Self {
        let branch_id = spec.id.clone();
        self.connectors
            .insert(branch_id, make_connector_factory(connector));
        upsert_branch_spec(&mut self.pending_branches, spec);
        self
    }

    /// Enables or disables inbound federated NGC RPCs (`/gap/ngc/v1/*`, `FED-002`, `FED-013`).
    #[must_use]
    pub fn with_peer_inbound(mut self, enabled: bool) -> Self {
        self.peer_inbound_enabled = Some(enabled);
        self
    }

    /// Sets `federation.mtls.require_client_cert` (subject to profile validation rules).
    #[must_use]
    pub fn with_peer_inbound_require_mtls(mut self, require: bool) -> Self {
        self.peer_inbound_require_mtls = Some(require);
        self
    }

    /// Overrides the inbound A2A `A2aTaskBackend` served on `/a2a` (`CMP-024`).
    #[must_use]
    pub fn with_a2a_backend(mut self, backend: Arc<dyn A2aTaskBackend>) -> Self {
        self.a2a_backend = Some(backend);
        self
    }

    /// Installs an [`A2aTextAgentHandler`] hook for natural-language `{ text }` A2A requests
    /// while structured `{ gapql }` requests keep running deterministically via `TaskEngine`
    /// (`CMP-029`, `ADR-047`).
    #[must_use]
    pub fn with_a2a_text_agent(mut self, handler: Arc<dyn A2aTextAgentHandler>) -> Self {
        self.a2a_text_agent = Some(handler);
        self
    }

    /// Sets the advertised base URL in the served A2A `AgentCard` (`/.well-known/agent-card.json`).
    #[must_use]
    pub fn with_a2a_base_url(mut self, url: impl Into<String>) -> Self {
        self.a2a_base_url = Some(url.into());
        self
    }

    /// Overrides the [`FleetRuntimeProvider`] supplying `/a2a/v1/fleet/runtime` descriptors when
    /// `[a2a]` enables enterprise fleet introspection (`PROF-005`..`PROF-007`).
    #[must_use]
    pub fn with_a2a_fleet_provider(mut self, provider: Arc<dyn FleetRuntimeProvider>) -> Self {
        self.a2a_fleet_provider = Some(provider);
        self
    }

    /// Overrides the `Query.gap.decide` evaluation service (`GQL-025`, `RTE-050`).
    #[must_use]
    pub fn with_decision_service(mut self, service: Arc<dyn DecisionEvaluationService>) -> Self {
        self.decision_service = Some(service);
        self
    }

    /// Overrides the System-1 router backend mode (`RTE-044`, `INV-17`).
    #[must_use]
    pub fn with_s1_mode(mut self, mode: S1BackendMode) -> Self {
        self.s1_mode = Some(mode);
        self
    }

    /// Compiles and attaches inline Cedar authorization policy text against
    /// [`DEFAULT_CEDAR_SCHEMA`] (`INV-04`, `FED-013`).
    ///
    /// Multiple calls accumulate policies into the same compiled [`PolicyStore`].
    ///
    /// # Errors
    ///
    /// Returns [`AssembleError`] if Cedar schema or policy compilation fails.
    pub fn with_cedar_policy(
        mut self,
        policy_src: impl Into<String>,
    ) -> Result<Self, AssembleError> {
        self.policy_sources.push(policy_src.into());
        let refs: Vec<&str> = self.policy_sources.iter().map(String::as_str).collect();
        let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &refs).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.policy_dir".to_owned(),
                resolved_path: "<embedded-cedar-policy>".to_owned(),
                reason: err.to_string(),
            })
        })?;
        self.policy_store = Some(Arc::new(PolicyStore::new(compiled)));
        Ok(self)
    }

    /// Compiles Cedar policy sources against an explicit Cedar schema (e.g. extending
    /// [`DEFAULT_CEDAR_SCHEMA`] with `transport_origin?: String, transport_uid?: Long,
    /// transport_fingerprint?: String` for `OPS-056`) and attaches the [`PolicyStore`].
    ///
    /// # Errors
    ///
    /// Returns [`AssembleError`] if Cedar schema or policy compilation fails.
    pub fn with_cedar_policy_with_schema(
        mut self,
        schema_src: &str,
        policy_src: impl Into<String>,
    ) -> Result<Self, AssembleError> {
        self.policy_sources.push(policy_src.into());
        let refs: Vec<&str> = self.policy_sources.iter().map(String::as_str).collect();
        let compiled = CompiledPolicySet::compile(schema_src, &refs).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.policy_dir".to_owned(),
                resolved_path: "<embedded-cedar-policy>".to_owned(),
                reason: err.to_string(),
            })
        })?;
        self.policy_store = Some(Arc::new(PolicyStore::new(compiled)));
        Ok(self)
    }

    /// Attaches a pre-compiled [`PolicyStore`] directly (`FED-014`, `SEC-020`).
    #[must_use]
    pub fn with_policy_store(mut self, store: Arc<PolicyStore>) -> Self {
        self.policy_store = Some(store);
        self
    }

    fn apply_config_overrides(
        cfg: &mut GapConfig,
        sqlite_path: Option<PathBuf>,
        peer_inbound_enabled: Option<bool>,
        peer_inbound_require_mtls: Option<bool>,
        pending_branches: Vec<BranchSpec>,
    ) {
        if let Some(path) = sqlite_path {
            cfg.storage.sqlite_path = path.display().to_string();
        }
        if let Some(enabled) = peer_inbound_enabled {
            cfg.federation.inbound_enabled = enabled;
        }
        if let Some(require_mtls) = peer_inbound_require_mtls {
            cfg.federation.mtls.require_client_cert = require_mtls;
        }
        for spec in pending_branches {
            upsert_branch_spec(&mut cfg.branches, spec);
        }
    }

    /// Validates configuration, compiles/assembles the gateway, and emits non-fatal composition
    /// warnings (`FED-013`, `NGC-030`).
    ///
    /// # Errors
    ///
    /// Returns [`AssembleError`] if configuration validation, connector assembly, supergraph
    /// composition, or transport setup fails.
    pub async fn build(self) -> Result<EmbeddedGateway, AssembleError> {
        Box::pin(async move {
            let server_file = match self.source {
                BuilderSource::Config(mut cfg) => {
                    Self::apply_config_overrides(
                        &mut cfg,
                        self.sqlite_path,
                        self.peer_inbound_enabled,
                        self.peer_inbound_require_mtls,
                        self.pending_branches,
                    );
                    let base_dir = self.base_dir.unwrap_or_else(|| PathBuf::from("."));
                    if self.env_overrides.is_empty() {
                        ServerFile::from_config_in_dir(*cfg, base_dir)?
                    } else {
                        ServerFile::from_config_in_dir_with_env(
                            *cfg,
                            base_dir,
                            self.env_overrides,
                        )?
                    }
                }
                BuilderSource::ServerFile(mut sf) => {
                    if let Some(base_dir) = self.base_dir {
                        sf.set_base_dir(base_dir);
                    }
                    sf.extend_env_overrides(self.env_overrides);
                    {
                        let cfg = sf.config_mut();
                        Self::apply_config_overrides(
                            cfg,
                            self.sqlite_path,
                            self.peer_inbound_enabled,
                            self.peer_inbound_require_mtls,
                            self.pending_branches,
                        );
                        cfg.validate().map_err(ServerConfigError::Config)?;
                    }
                    *sf
                }
            };

            let configured_embedders = build_configured_embedders(&server_file)
                .map_err(EmbedWiringError::into_assemble_error)?;
            let factory = CompositeBranchFactory::new(self.connectors);
            let extras = AssembleExtras {
                a2a_backend_override: self.a2a_backend,
                a2a_text_agent: self.a2a_text_agent,
                a2a_base_url: self.a2a_base_url,
                a2a_fleet_provider_override: self.a2a_fleet_provider,
                s1_mode_override: self.s1_mode,
                decision_service_override: self.decision_service,
                policy_store_override: self.policy_store,
            };
            let mut assembled = Box::pin(assemble_with_embedders_persisted_store_and_extras(
                &server_file,
                &factory,
                Arc::new(EmptyPersistedStore),
                configured_embedders,
                extras,
            ))
            .await?;

            let snap = assembled.snapshot_handle.pin();
            for branch in snap.branches.values() {
                let has_mutation = branch
                    .operations
                    .iter()
                    .any(|op| op.kind == OpKind::Mutation);
                if has_mutation && !branch.capabilities.idempotency {
                    assembled.warnings.push(CompositionWarning {
                        branch_id: branch.id.clone(),
                        code: ErrorCode::ValidationError,
                        message: format!(
                            "embedded branch `{}` exposes mutating operations without declaring `capabilities.idempotency = true` (`FED-013`, `NGC-030`)",
                            branch.id
                        ),
                        locations: Vec::new(),
                    });
                }
            }

            let assembled = Arc::new(assembled);
            let transport_controller = Arc::new(
                TransportModeController::try_new(Arc::clone(&assembled))
                    .map_err(|err| AssembleError::TransportMode(err.to_string()))?,
            );
            Ok(EmbeddedGateway {
                assembled,
                transport_controller,
            })
        })
        .await
    }
}

/// Assembled in-process GAP gateway ready to mount into an `axum` router, toggle concurrent
/// transport modes (`0/3..3/3`), or serve over TCP (`FED-013`, `OPS-050`).
pub struct EmbeddedGateway {
    assembled: Arc<Assembled>,
    transport_controller: Arc<TransportModeController>,
}

impl fmt::Debug for EmbeddedGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedGateway")
            .field(
                "snapshot_generation",
                &self.assembled.snapshot_handle.generation(),
            )
            .field("warnings", &self.assembled.warnings.len())
            .field(
                "transport_modes",
                &self.transport_controller.status().active_mode_count,
            )
            .finish_non_exhaustive()
    }
}

impl EmbeddedGateway {
    /// Builds an [`axum::Router`] backed by this gateway's [`AppState`](gap_transport::AppState).
    ///
    /// Callers using [`Self::router`] directly must keep `self` alive for as long as the router is
    /// serving requests so background branch handles remain active. Prefer [`Self::into_router`]
    /// when transferring ownership to `axum::serve`.
    pub fn router(&self) -> Router {
        gap_transport::router(Arc::clone(&self.assembled.app_state))
    }

    /// Consumes `self` into an [`axum::Router`] that owns the backing [`Assembled`] runtime handles
    /// via an `axum::Extension<Arc<Assembled>>` layer (`FED-013`).
    pub fn into_router(self) -> Router {
        let state = Arc::clone(&self.assembled.app_state);
        gap_transport::router(state).layer(Extension(self.assembled))
    }

    /// Builds an [`axum::Router`] with explicit core and protocol-facade routes and **no**
    /// fallback handler so host routers can merge it with their own `.fallback(...)` (`FED-014`).
    pub fn routes_explicit(&self) -> Router {
        gap_transport::router_without_fallback(Arc::clone(&self.assembled.app_state))
    }

    /// Consumes `self` into an explicit [`axum::Router`] without `.fallback(...)` while keeping
    /// the backing [`Assembled`] runtime alive via an `Extension<Arc<Assembled>>` layer (`FED-014`).
    pub fn into_routes_explicit(self) -> Router {
        let state = Arc::clone(&self.assembled.app_state);
        gap_transport::router_without_fallback(state).layer(Extension(self.assembled))
    }

    /// Executes a GAP-QL document directly in process under `ctx` without HTTP serialization (`FED-014`, `INV-01`).
    ///
    /// If `ctx.principal` carries no transport provenance yet, stamps [`TransportOrigin::InProcess`]
    /// so transport-aware Cedar policies remain consistent across all entry modes (`OPS-056`).
    pub async fn execute(
        &self,
        mut ctx: RequestContext,
        query: &str,
        variables: serde_json::Value,
        operation_name: Option<&str>,
    ) -> GraphqlResponse {
        if !ctx.principal.attrs.contains_key(ATTR_TRANSPORT_ORIGIN) {
            ctx.principal =
                ctx.principal
                    .with_transport_origin(TransportOrigin::InProcess, None, None);
        }
        let var_map = match variables {
            serde_json::Value::Null => serde_json::Map::new(),
            serde_json::Value::Object(map) => map,
            _ => {
                return GraphqlResponse {
                    data: None,
                    errors: vec![GapError::new(
                        ErrorCode::ValidationError,
                        "GraphQL variables must be a JSON object or null",
                    )],
                    extensions: serde_json::Map::new(),
                };
            }
        };
        let req = GraphqlRequest {
            query: Some(query.to_owned()),
            operation_name: operation_name.map(str::to_owned),
            variables: var_map,
            extensions: serde_json::Map::new(),
        };
        Box::pin(GraphqlEngine::execute(&self.assembled.engine, &ctx, req)).await
    }

    /// Evaluates a bounded non-generative System-1 decision batch directly in process (`FED-014`, `GQL-025`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if the underlying decision service fails.
    pub async fn decide(
        &self,
        ctx: &RequestContext,
        req: DecideBatchRequest,
    ) -> GapResult<DecisionBatchView> {
        self.assembled
            .decision_service
            .evaluate_decisions(ctx, req)
            .await
    }

    /// Hot-registers or updates an in-process NGC [`Connector`] and publishes a new monotonic
    /// snapshot generation without dropping existing branches' live bulkheads/breakers (`FED-014`, `INV-01`, `INV-02`).
    ///
    /// # Errors
    ///
    /// Returns [`AssembleError`] if `branch_id`, connector `Describe`, composition, or snapshot
    /// publication fails; on error, no partial swap persists.
    pub async fn register_branch<C: Connector + 'static>(
        &self,
        branch_id: impl Into<String>,
        connector: C,
        trust: TrustTier,
    ) -> Result<u64, AssembleError> {
        self.assembled
            .dynamic_manager
            .register_branch(branch_id, connector, trust)
            .await
    }

    /// Unregisters a mounted branch, publishes the reduced snapshot before retiring its client
    /// handle so in-flight requests pinning the prior snapshot complete cleanly (`FED-014`, `INV-01`, `INV-02`).
    ///
    /// # Errors
    ///
    /// Returns [`AssembleError`] if `branch_id` is invalid/missing, recomposition violates active
    /// constraints, or snapshot publication fails.
    pub async fn unregister_branch(&self, branch_id: &str) -> Result<u64, AssembleError> {
        self.assembled
            .dynamic_manager
            .unregister_branch(branch_id)
            .await
    }

    /// Borrows the underlying [`Assembled`] gateway state and handles.
    #[must_use]
    pub fn assembled(&self) -> &Assembled {
        &self.assembled
    }

    /// Returns the shared [`TransportModeController`] governing `0/3..3/3` concurrent transport modes (`OPS-050`).
    #[must_use]
    pub const fn transport_controller(&self) -> &Arc<TransportModeController> {
        &self.transport_controller
    }

    /// Hot-toggles all 3 transport modes atomically (`OPS-050`, `RUN-090`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if pre-bind validation or socket binding fails.
    pub async fn set_transport_modes(
        &self,
        modes: TransportModesConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        Box::pin(self.transport_controller.set_transport_modes(modes)).await
    }

    /// Hot-toggles `local_ipc` while preserving other active modes (`OPS-050`, `FED-020`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if pre-bind validation or UDS binding fails.
    pub async fn enable_local_ipc(
        &self,
        cfg: LocalIpcModeConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        Box::pin(self.transport_controller.enable_local_ipc(cfg)).await
    }

    /// Hot-toggles `offline_lan` while preserving other active modes (`OPS-050`, `FED-023`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if TLS setup or TCP binding fails.
    pub async fn enable_offline_lan(
        &self,
        cfg: OfflineLanModeConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        Box::pin(self.transport_controller.enable_offline_lan(cfg)).await
    }

    /// Hot-toggles `http_server` while preserving other active modes (`OPS-050`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if address validation or TCP/QUIC binding fails.
    pub async fn enable_http_server(
        &self,
        cfg: HttpServerModeConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        Box::pin(self.transport_controller.enable_http_server(cfg)).await
    }

    /// Borrows the warm-start [`SnapshotCache`] attached to this gateway (`OPS-054`).
    #[must_use]
    pub fn snapshot_cache(&self) -> &Arc<SnapshotCache> {
        &self.assembled.snapshot_cache
    }

    /// Returns the [`SnapshotCacheBootstrapStatus`] recorded when this gateway assembled (`OPS-054`).
    #[must_use]
    pub fn snapshot_cache_status(&self) -> &SnapshotCacheBootstrapStatus {
        &self.assembled.snapshot_cache_outcome
    }

    /// Returns non-fatal composition and `FED-013`/`NGC-030` idempotency warnings captured at build.
    #[must_use]
    pub fn warnings(&self) -> &[CompositionWarning] {
        &self.assembled.warnings
    }

    /// Serves this embedded gateway over `listener` until graceful `SIGTERM`/`SIGINT` shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`RunError`] if signal setup or HTTP serving fails.
    pub async fn serve(self, listener: TcpListener) -> Result<(), RunError> {
        serve_http_arc(self.assembled, listener).await
    }
}
