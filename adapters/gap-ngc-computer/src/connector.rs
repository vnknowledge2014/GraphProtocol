//! Native Graph Connector (`Connector`) implementation for desktop computer-use branches
//! (`CUA-001`..`CUA-003`, `CUA-005`..`CUA-014`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use gap_core::config::{ComputerBranchSpec, ComputerDriverKind, Profile, SecretRef};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::foreach::{ForeachConfig, foreach};
use gap_ngc_sdk::json::{from_json_str, to_json_string};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
    HealthResponse, MutateRequest, MutateResponse, MutationOutcome, OpKind, OperationDescriptor,
    Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus, SideEffectHint, VariableSet,
};
use gap_sec::authn::crypto::{Ed25519VerifyingKey, base64_encode, blake3_hash, ct_eq, hex_encode};
use gap_sec::session_risk::RuleOfTwoFlags;
use gap_sec::vault::{Redactor, SecretString, Vault, VaultError};
use serde_json::{Value, json};

use crate::driver::{
    AxNode, DesktopAction, DesktopActionKind, DesktopDriver, LinuxAtSpiDriver, MacOsAxDriver,
    SandboxedDesktopDriver, WindowsUiaDriver,
};
use crate::macro_distill::{ActionTraceEntry, compile_macro};
use crate::policy::{
    ActionGateRequest, AxTreeSnapshot, COMPUTER_PROTOCOL_TAG, ComputerPolicy, ComputerPolicyError,
    DeadlineGuard, KillSwitch, MAX_APPROVAL_AGE_SECS, SessionBudget, SetOfMarkEntry, diff_ax_trees,
    finalize_screen_capture, is_destructive_hotkey, is_destructive_label, is_secure_node,
    mask_node_if_sensitive, spotlight_text,
};

const MAX_SESSIONS: usize = 256;
const MAX_TRACES_PER_SESSION: usize = 512;
const MAX_REPLAY_IDS_PER_TENANT: usize = 1024;

/// List open windows across allowlisted desktop apps (`CUA-001`, `CUA-008`).
pub const OP_COMPUTER_LIST_WINDOWS: &str = "computerListWindows";
/// Capture semantic AX tree snapshot (or incremental diff) for a window (`CUA-001`, `CUA-013`).
pub const OP_COMPUTER_SNAPSHOT_TREE: &str = "computerSnapshotTree";
/// Find semantic AX nodes matching role/label predicates (`CUA-001`, `CUA-005`).
pub const OP_COMPUTER_FIND_NODES: &str = "computerFindNodes";
/// Opt-in bounded non-cacheable screenshot capture with BLAKE3 digest (`CUA-007`).
pub const OP_COMPUTER_CAPTURE_SCREEN: &str = "computerCaptureScreen";
/// Execute a non-secret desktop action gated by policy/approvals (`CUA-006`, `CUA-008`).
pub const OP_COMPUTER_ACT: &str = "computerAct";
/// Inject a vault-resolved `SecretRef` into a secure field without exposing it (`CUA-005`).
pub const OP_COMPUTER_TYPE_SECRET: &str = "computerTypeSecret";
/// Press a keyboard shortcut gated by destructive hotkey approval rules (`CUA-006`).
pub const OP_COMPUTER_PRESS_HOTKEY: &str = "computerPressHotkey";
/// Compile verified action traces into deterministic replayable macros (`CUA-012`).
pub const OP_COMPUTER_COMPILE_MACRO: &str = "computerCompileMacro";

/// All operations exposed by [`ComputerConnector`].
pub const COMPUTER_OPERATIONS: &[&str] = &[
    OP_COMPUTER_LIST_WINDOWS,
    OP_COMPUTER_SNAPSHOT_TREE,
    OP_COMPUTER_FIND_NODES,
    OP_COMPUTER_CAPTURE_SCREEN,
    OP_COMPUTER_ACT,
    OP_COMPUTER_TYPE_SECRET,
    OP_COMPUTER_PRESS_HOTKEY,
    OP_COMPUTER_COMPILE_MACRO,
];

const SCHEMA_SDL: &str = r#"
type ComputerWindow {
  windowId: ID!
  appId: String!
  title: String!
  focused: Boolean!
}

type ComputerAxNode {
  nodeId: ID!
  role: String!
  name: String!
  description: String
  value: String
  enabled: Boolean!
  focused: Boolean!
  isSecure: Boolean!
  masked: Boolean!
}

type Query {
  computerListWindows: [ComputerWindow!]!
  computerSnapshotTree(windowId: ID!, diffFromSnapshotId: ID): JSON!
  computerFindNodes(windowId: ID!, role: String, nameContains: String, focusedOnly: Boolean): [ComputerAxNode!]!
  computerCaptureScreen(windowId: ID!, includeSetOfMark: Boolean): JSON!
  computerCompileMacro(appId: String!, trace: JSON): JSON!
}

type Mutation {
  computerAct(windowId: ID!, nodeId: ID, action: String!, text: String, externalEgress: Boolean, accessesSensitive: Boolean): JSON!
  computerTypeSecret(windowId: ID!, nodeId: ID!, secretRef: String!): JSON!
  computerPressHotkey(windowId: ID!, hotkey: String!, externalEgress: Boolean): JSON!
}
"#;

/// Configuration for constructing a [`ComputerConnector`].
pub struct ComputerConnectorConfig {
    /// Connector instance identifier.
    pub connector_id: String,
    /// Semantic version string.
    pub connector_version: String,
    /// Branch configuration from `gap.toml`.
    pub spec: ComputerBranchSpec,
    /// Deployment profile (`Profile::Prod` fails closed on `local_desktop`, `CUA-008`).
    pub profile: Profile,
    /// Optional trust tier (defaults to `TrustTier::T2`, `CUA-002`).
    pub trust_tier: Option<TrustTier>,
    /// Optional custom driver override (defaults to `spec.driver`).
    pub driver: Option<Arc<dyn DesktopDriver>>,
    /// Optional secret vault used by `computerTypeSecret` (`CUA-005`).
    pub vault: Option<Arc<dyn Vault>>,
    /// Shared secret redactor applied across outputs and errors (`CUA-005`).
    pub redactor: Arc<Redactor>,
    /// Cooperative session kill switch (`CUA-010`).
    pub kill_switch: KillSwitch,
    /// Pinned GAP snapshot generation attached to live responses (`INV-01`, `CUA-014`).
    pub snapshot_generation: u64,
}

impl ComputerConnectorConfig {
    /// Builds a sandboxed default configuration suitable for tests and local sandboxes.
    #[must_use]
    pub fn sandboxed(connector_id: impl Into<String>, spec: ComputerBranchSpec) -> Self {
        Self {
            connector_id: connector_id.into(),
            connector_version: "0.1.0".to_owned(),
            spec,
            profile: Profile::Dev,
            trust_tier: None,
            driver: None,
            vault: None,
            redactor: Arc::new(Redactor::new()),
            kill_switch: KillSwitch::new(),
            snapshot_generation: 1,
        }
    }
}

struct SessionState {
    budget: SessionBudget,
    risk_flags: RuleOfTwoFlags,
    snapshots: BTreeMap<String, AxTreeSnapshot>,
    snapshot_seq: u64,
    traces: Vec<ActionTraceEntry>,
}

struct ComputerConnectorInner {
    connector_id: String,
    connector_version: String,
    spec_hash: String,
    policy: ComputerPolicy,
    driver: Arc<dyn DesktopDriver>,
    vault: Option<Arc<dyn Vault>>,
    redactor: Arc<Redactor>,
    kill_switch: KillSwitch,
    snapshot_generation: u64,
    sessions: Mutex<BTreeMap<String, SessionState>>,
    /// Per-tenant replay cache for verified `ApprovalProof.approval_id` values (`CUA-006`, `INV-09`).
    approval_replay: Mutex<BTreeMap<String, BTreeMap<String, std::time::Instant>>>,
}

/// Semantic-first desktop accessibility [`Connector`] (`CUA-001`..`CUA-014`).
#[derive(Clone)]
pub struct ComputerConnector {
    inner: Arc<ComputerConnectorInner>,
}

impl ComputerConnector {
    /// Validates `config` (including `CUA-003`, `CUA-007`, `CUA-008`, `CUA-010`) and builds a [`ComputerConnector`].
    pub fn new(config: ComputerConnectorConfig) -> Result<Self, ComputerPolicyError> {
        let policy = ComputerPolicy::from_spec(&config.spec, config.profile, config.trust_tier)?;
        let driver: Arc<dyn DesktopDriver> = match config.driver {
            Some(d) => d,
            None => match config.spec.driver {
                ComputerDriverKind::Sandboxed => Arc::new(SandboxedDesktopDriver::default()),
                ComputerDriverKind::MacOsAx => Arc::new(MacOsAxDriver::default()),
                ComputerDriverKind::LinuxAtSpi => Arc::new(LinuxAtSpiDriver::default()),
                ComputerDriverKind::WindowsUia => Arc::new(WindowsUiaDriver::default()),
            },
        };
        let sig_input = format!(
            "{}:{}:{}:{}:{}",
            config.connector_id,
            config.connector_version,
            COMPUTER_PROTOCOL_TAG,
            trust_label(policy.trust_tier),
            SCHEMA_SDL
        );
        let spec_hash = hex_encode(&blake3_hash(sig_input.as_bytes()));

        Ok(Self {
            inner: Arc::new(ComputerConnectorInner {
                connector_id: config.connector_id,
                connector_version: config.connector_version,
                spec_hash,
                policy,
                driver,
                vault: config.vault,
                redactor: config.redactor,
                kill_switch: config.kill_switch,
                snapshot_generation: config.snapshot_generation,
                sessions: Mutex::new(BTreeMap::new()),
                approval_replay: Mutex::new(BTreeMap::new()),
            }),
        })
    }

    /// Returns a clone of this connector configured with an Ed25519 verifying key for
    /// cryptographic `ApprovalProof` verification (`CUA-006`).
    #[must_use]
    pub fn with_approval_verifying_key(&self, key: Ed25519VerifyingKey) -> Self {
        let inner = &self.inner;
        Self {
            inner: Arc::new(ComputerConnectorInner {
                connector_id: inner.connector_id.clone(),
                connector_version: inner.connector_version.clone(),
                spec_hash: inner.spec_hash.clone(),
                policy: inner.policy.clone().with_approval_verifying_key(key),
                driver: Arc::clone(&inner.driver),
                vault: inner.vault.clone(),
                redactor: Arc::clone(&inner.redactor),
                kill_switch: inner.kill_switch.clone(),
                snapshot_generation: inner.snapshot_generation,
                sessions: Mutex::new(BTreeMap::new()),
                approval_replay: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    /// Returns the validated [`ComputerPolicy`].
    #[must_use]
    pub fn policy(&self) -> &ComputerPolicy {
        &self.inner.policy
    }

    /// Returns the connector's cooperative [`KillSwitch`].
    #[must_use]
    pub fn kill_switch(&self) -> KillSwitch {
        self.inner.kill_switch.clone()
    }

    /// Returns the configured [`TrustTier`] (`TrustTier::T2` by default, `CUA-002`).
    #[must_use]
    pub fn trust_tier(&self) -> TrustTier {
        self.inner.policy.trust_tier
    }

    /// Returns the canonical `Protocol::Custom` tag (`"computer"`, `CUA-002`).
    #[must_use]
    pub const fn protocol_tag(&self) -> &'static str {
        COMPUTER_PROTOCOL_TAG
    }

    fn session_key(
        tenant_id: &str,
        principal_id: &str,
        metadata: &BTreeMap<String, String>,
    ) -> String {
        if let Some(session) = metadata
            .get("x-gap-session-id")
            .or_else(|| metadata.get("session-id"))
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        {
            let digest =
                blake3_hash(format!("{}\0{tenant_id}\0{session}", tenant_id.len()).as_bytes());
            return format!("sid:{}:{}", tenant_id.len(), hex_encode(&digest));
        }
        // When `x-gap-session-id` is absent, bind session budgets and Rule-of-Two taint to the
        // canonical `(tenant_id, principal_id)` tuple — never `request_id`.
        let fallback_principal = if principal_id.is_empty() {
            metadata
                .get("x-gap-principal-id")
                .or_else(|| metadata.get("x-gap-principal"))
                .or_else(|| metadata.get("principal"))
                .map_or("anonymous", String::as_str)
        } else {
            principal_id
        };
        let digest = blake3_hash(
            format!(
                "{}:{tenant_id}:{}:{fallback_principal}",
                tenant_id.len(),
                fallback_principal.len()
            )
            .as_bytes(),
        );
        format!("tp:{}", hex_encode(&digest))
    }

    fn check_and_record_approval_replay(
        &self,
        tenant_id: &str,
        approval_id: &str,
    ) -> NgcResult<()> {
        let mut guard = self.inner.approval_replay.lock().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay lock poisoned")
        })?;
        let now = std::time::Instant::now();
        let ttl = std::time::Duration::from_secs(
            u64::try_from(MAX_APPROVAL_AGE_SECS.max(1)).unwrap_or(300),
        );
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        bucket.retain(|_, seen| now.saturating_duration_since(*seen) <= ttl);
        if bucket.contains_key(approval_id) {
            return Err(self.policy_err(ComputerPolicyError::ApprovalRequired {
                reason: "replayed ApprovalProof approval_id".to_owned(),
            }));
        }
        if bucket.len() >= MAX_REPLAY_IDS_PER_TENANT
            && let Some(oldest_key) = bucket
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
        {
            bucket.remove(&oldest_key);
        }
        bucket.insert(approval_id.to_owned(), now);
        Ok(())
    }

    fn ensure_session_guard(
        &self,
        session_key: &str,
        scope: &CallScope,
    ) -> NgcResult<(DeadlineGuard, RuleOfTwoFlags)> {
        let mut sessions = self.inner.sessions.lock().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "session state lock poisoned")
        })?;
        if !sessions.contains_key(session_key)
            && sessions.len() >= MAX_SESSIONS
            && let Some(oldest) = sessions.keys().next().cloned()
        {
            sessions.remove(&oldest);
        }
        let state = sessions
            .entry(session_key.to_owned())
            .or_insert_with(|| SessionState {
                budget: SessionBudget::new(
                    self.inner.kill_switch.clone(),
                    self.inner.policy.max_actions_per_session,
                    self.inner.policy.session_timeout(),
                ),
                risk_flags: RuleOfTwoFlags::default(),
                snapshots: BTreeMap::new(),
                snapshot_seq: 0,
                traces: Vec::new(),
            });
        let guard = state
            .budget
            .start_guard(Some(scope.deadline.into_std()), scope.cancel.is_cancelled())
            .map_err(|e| self.policy_err(e))?;
        Ok((guard, state.risk_flags))
    }

    fn consume_action(&self, session_key: &str) -> NgcResult<u32> {
        let sessions = self.inner.sessions.lock().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "session state lock poisoned")
        })?;
        let Some(state) = sessions.get(session_key) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "missing session budget state",
            ));
        };
        state
            .budget
            .acquire_action()
            .map_err(|e| self.policy_err(e))
    }

    fn record_session_flags(&self, session_key: &str, flags: RuleOfTwoFlags) {
        if let Ok(mut sessions) = self.inner.sessions.lock()
            && let Some(state) = sessions.get_mut(session_key)
        {
            state.risk_flags = state.risk_flags.union(flags);
        }
    }

    fn record_trace(&self, session_key: &str, entry: ActionTraceEntry) {
        if let Ok(mut sessions) = self.inner.sessions.lock()
            && let Some(state) = sessions.get_mut(session_key)
        {
            if state.traces.len() >= MAX_TRACES_PER_SESSION {
                let overflow = state.traces.len() - MAX_TRACES_PER_SESSION + 1;
                state.traces.drain(0..overflow);
            }
            state.traces.push(entry);
        }
    }

    fn store_and_optionally_diff(
        &self,
        session_key: &str,
        window_id: &str,
        app_id: &str,
        window_title: String,
        nodes: Vec<AxNode>,
        diff_from: Option<&str>,
    ) -> NgcResult<Value> {
        let mut sessions = self.inner.sessions.lock().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "session state lock poisoned")
        })?;
        let state = sessions
            .entry(session_key.to_owned())
            .or_insert_with(|| SessionState {
                budget: SessionBudget::new(
                    self.inner.kill_switch.clone(),
                    self.inner.policy.max_actions_per_session,
                    self.inner.policy.session_timeout(),
                ),
                risk_flags: RuleOfTwoFlags::default(),
                snapshots: BTreeMap::new(),
                snapshot_seq: 0,
                traces: Vec::new(),
            });
        state.snapshot_seq += 1;
        let snapshot_id = format!("{window_id}:snap-{}", state.snapshot_seq);
        let snap = AxTreeSnapshot {
            snapshot_id,
            generation: self.inner.snapshot_generation,
            app_id: app_id.to_owned(),
            window_id: window_id.to_owned(),
            window_title,
            nodes,
            cacheable: false,
        };
        let payload = if let Some(base_id) = diff_from {
            let base = state.snapshots.get(base_id).ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("base snapshot `{base_id}` not found in session"),
                )
            })?;
            let diff = diff_ax_trees(base, &snap);
            json!({
                "mode": "diff",
                "diff": diff,
                "protocol": COMPUTER_PROTOCOL_TAG,
                "trust": trust_label(self.inner.policy.trust_tier),
                "untrusted": !matches!(self.inner.policy.trust_tier, TrustTier::T0),
                "cacheable": false,
                "snapshotGeneration": self.inner.snapshot_generation,
            })
        } else {
            json!({
                "mode": "full",
                "snapshot": snap,
                "protocol": COMPUTER_PROTOCOL_TAG,
                "trust": trust_label(self.inner.policy.trust_tier),
                "untrusted": !matches!(self.inner.policy.trust_tier, TrustTier::T0),
                "cacheable": false,
                "snapshotGeneration": self.inner.snapshot_generation,
            })
        };
        // Bound stored snapshots per session to avoid unbounded memory growth.
        if state.snapshots.len() >= 16
            && let Some(oldest) = state.snapshots.keys().next().cloned()
        {
            state.snapshots.remove(&oldest);
        }
        state.snapshots.insert(snap.snapshot_id.clone(), snap);
        Ok(payload)
    }

    fn policy_err(&self, err: ComputerPolicyError) -> NgcErrorInfo {
        let code = match &err {
            ComputerPolicyError::KillSwitchTriggered
            | ComputerPolicyError::SessionDeadlineExceeded => NgcErrorCode::DeadlineExceeded,
            ComputerPolicyError::SessionActionCapExceeded { .. }
            | ComputerPolicyError::ScreenshotTooLarge { .. } => NgcErrorCode::ResourceExhausted,
            ComputerPolicyError::DeniedApp { .. }
            | ComputerPolicyError::AppNotAllowlisted { .. }
            | ComputerPolicyError::LocalDesktopNotAllowed
            | ComputerPolicyError::LocalDesktopForbiddenInProd
            | ComputerPolicyError::ScreenshotsDisabled
            | ComputerPolicyError::SetOfMarkDisabled
            | ComputerPolicyError::ApprovalRequired { .. }
            | ComputerPolicyError::RuleOfTwoEscalationRequired { .. } => {
                NgcErrorCode::PermissionDenied
            }
            ComputerPolicyError::VaultUnavailable { .. } => NgcErrorCode::Unavailable,
            ComputerPolicyError::EmptyAllowedApps
            | ComputerPolicyError::InvalidAppIdentifier { .. }
            | ComputerPolicyError::InvalidBounds { .. }
            | ComputerPolicyError::InvalidEndpoint { .. }
            | ComputerPolicyError::IdempotencyKeyRequired { .. }
            | ComputerPolicyError::InvalidSecretRef { .. }
            | ComputerPolicyError::InvalidMacroTrace { .. } => NgcErrorCode::InvalidArgument,
        };
        NgcErrorInfo::new(
            code,
            self.inner.redactor.redact_error_message(&err.to_string()),
        )
    }

    fn driver_err(&self, err: crate::driver::DriverError) -> NgcErrorInfo {
        let code = match &err {
            crate::driver::DriverError::WindowNotFound { .. }
            | crate::driver::DriverError::NodeNotFound { .. } => NgcErrorCode::NotFound,
            crate::driver::DriverError::Cancelled => NgcErrorCode::Cancelled,
            crate::driver::DriverError::ShellCommandForbidden { .. } => {
                NgcErrorCode::PermissionDenied
            }
            crate::driver::DriverError::InvalidAction { .. } => NgcErrorCode::InvalidArgument,
            crate::driver::DriverError::ExecutionFailed { .. }
            | crate::driver::DriverError::InvalidOutput { .. } => NgcErrorCode::Unavailable,
        };
        NgcErrorInfo::new(
            code,
            self.inner.redactor.redact_error_message(&err.to_string()),
        )
    }

    fn sanitize_node(&self, raw: &AxNode, window_id: &str) -> AxNode {
        let mut node = mask_node_if_sensitive(raw, self.inner.policy.mask_sensitive_fields);
        let source = format!("{COMPUTER_PROTOCOL_TAG}:{window_id}:{}", node.node_id);
        let trust = self.inner.policy.trust_tier;
        node.name = spotlight_text(trust, &source, &self.inner.redactor.redact_text(&node.name));
        if !node.description.is_empty() {
            node.description = spotlight_text(
                trust,
                &source,
                &self.inner.redactor.redact_text(&node.description),
            );
        }
        if !node.masked
            && let Some(val) = &node.value
        {
            node.value = Some(spotlight_text(
                trust,
                &source,
                &self.inner.redactor.redact_text(val),
            ));
        }
        node.bounds = node.bounds.clamp();
        node
    }

    fn resolve_secret(&self, secret_ref_raw: &str) -> NgcResult<(SecretRef, SecretString)> {
        let parsed = SecretRef::from_str(secret_ref_raw).map_err(|err| {
            self.policy_err(ComputerPolicyError::InvalidSecretRef {
                reason: err.reason.to_owned(),
            })
        })?;
        let Some(vault) = &self.inner.vault else {
            return Err(self.policy_err(ComputerPolicyError::VaultUnavailable {
                reason: "no vault configured".to_owned(),
            }));
        };
        let redactor = &self.inner.redactor;
        let resolved = match &parsed {
            SecretRef::Vault { provider, name } => {
                let uri = format!("secret://{provider}/{name}");
                vault.get_secret_redacted(&uri, redactor).or_else(|err| {
                    if is_vault_miss(&err) {
                        vault.get_secret_redacted(name, redactor)
                    } else {
                        Err(err)
                    }
                })
            }
            SecretRef::Env { var } => {
                let uri = format!("env://{var}");
                vault.get_secret_redacted(&uri, redactor).or_else(|err| {
                    if is_vault_miss(&err) {
                        vault.get_secret_redacted(var, redactor)
                    } else {
                        Err(err)
                    }
                })
            }
            SecretRef::File { path } => {
                let uri = format!("file://{path}");
                vault.get_secret_redacted(&uri, redactor).or_else(|err| {
                    if is_vault_miss(&err) {
                        vault.get_secret_redacted(path, redactor)
                    } else {
                        Err(err)
                    }
                })
            }
        }
        .map_err(|err| {
            self.policy_err(ComputerPolicyError::VaultUnavailable {
                reason: err.to_string(),
            })
        })?;
        Ok((parsed, resolved))
    }

    async fn run_query_op(
        &self,
        op: &str,
        args: &serde_json::Map<String, Value>,
        principal_id: &str,
        scope: &CallScope,
    ) -> NgcResult<Vec<Value>> {
        let session_key = Self::session_key(&scope.tenant_id, principal_id, &scope.metadata);
        let (guard, _prior_flags) = self.ensure_session_guard(&session_key, scope)?;
        let cancel_flag = guard.cancellation_flag();
        let trust = self.inner.policy.trust_tier;
        let untrusted = !matches!(trust, TrustTier::T0);

        match op {
            OP_COMPUTER_LIST_WINDOWS => {
                self.consume_action(&session_key)?;
                let windows = self
                    .inner
                    .driver
                    .list_windows(&cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                let mut allowed = Vec::new();
                for win in windows {
                    if let Ok(norm_app) = self.inner.policy.check_app(&win.app_id) {
                        let source = format!("{COMPUTER_PROTOCOL_TAG}:{}", win.window_id);
                        allowed.push(json!({
                            "windowId": win.window_id,
                            "appId": norm_app,
                            "title": spotlight_text(
                                trust,
                                &source,
                                &self.inner.redactor.redact_text(&win.title),
                            ),
                            "focused": win.focused,
                            "bounds": win.bounds.clamp(),
                        }));
                    }
                }
                if untrusted {
                    self.record_session_flags(
                        &session_key,
                        RuleOfTwoFlags {
                            a_ingested_untrusted: true,
                            b_accessed_sensitive: false,
                            c_external_side_effect: false,
                        },
                    );
                }
                // SDL declares `[ComputerWindow!]!`: emit 1 row per window.
                Ok(allowed)
            }
            OP_COMPUTER_SNAPSHOT_TREE => {
                self.consume_action(&session_key)?;
                let window_id = required_str(args, "windowId")?;
                let diff_from = args.get("diffFromSnapshotId").and_then(Value::as_str);
                let raw = self
                    .inner
                    .driver
                    .snapshot_tree(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                let norm_app = self
                    .inner
                    .policy
                    .check_app(&raw.window.app_id)
                    .map_err(|e| self.policy_err(e))?;
                let source = format!("{COMPUTER_PROTOCOL_TAG}:{}", raw.window.window_id);
                let title = spotlight_text(
                    trust,
                    &source,
                    &self.inner.redactor.redact_text(&raw.window.title),
                );
                let nodes: Vec<AxNode> = raw
                    .nodes
                    .iter()
                    .map(|n| self.sanitize_node(n, &raw.window.window_id))
                    .collect();
                if untrusted {
                    self.record_session_flags(
                        &session_key,
                        RuleOfTwoFlags {
                            a_ingested_untrusted: true,
                            b_accessed_sensitive: false,
                            c_external_side_effect: false,
                        },
                    );
                }
                let payload = self.store_and_optionally_diff(
                    &session_key,
                    &raw.window.window_id,
                    &norm_app,
                    title,
                    nodes,
                    diff_from,
                )?;
                Ok(vec![payload])
            }
            OP_COMPUTER_FIND_NODES => {
                self.consume_action(&session_key)?;
                let window_id = required_str(args, "windowId")?;
                let role_filter = args
                    .get("role")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase());
                let name_filter = args
                    .get("nameContains")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase());
                let focused_only = args
                    .get("focusedOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let raw = self
                    .inner
                    .driver
                    .snapshot_tree(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                self.inner
                    .policy
                    .check_app(&raw.window.app_id)
                    .map_err(|e| self.policy_err(e))?;
                let matched: Vec<Value> = raw
                    .nodes
                    .iter()
                    .filter(|n| {
                        role_filter
                            .as_deref()
                            .is_none_or(|rf| n.role.to_ascii_lowercase() == rf)
                            && name_filter
                                .as_deref()
                                .is_none_or(|nf| n.name.to_ascii_lowercase().contains(nf))
                            && (!focused_only || n.focused)
                    })
                    .filter_map(|n| {
                        serde_json::to_value(self.sanitize_node(n, &raw.window.window_id)).ok()
                    })
                    .collect();
                if untrusted {
                    self.record_session_flags(
                        &session_key,
                        RuleOfTwoFlags {
                            a_ingested_untrusted: true,
                            b_accessed_sensitive: false,
                            c_external_side_effect: false,
                        },
                    );
                }
                // SDL declares `[ComputerAxNode!]!`: emit 1 row per matched node.
                Ok(matched)
            }
            OP_COMPUTER_CAPTURE_SCREEN => {
                self.consume_action(&session_key)?;
                let window_id = required_str(args, "windowId")?;
                let include_som = args
                    .get("includeSetOfMark")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !self.inner.policy.allow_screenshots {
                    return Err(self.policy_err(ComputerPolicyError::ScreenshotsDisabled));
                }
                if include_som && !self.inner.policy.allow_set_of_mark {
                    return Err(self.policy_err(ComputerPolicyError::SetOfMarkDisabled));
                }
                let raw_snap = self
                    .inner
                    .driver
                    .snapshot_tree(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                self.inner
                    .policy
                    .check_app(&raw_snap.window.app_id)
                    .map_err(|e| self.policy_err(e))?;
                let raw_cap = self
                    .inner
                    .driver
                    .capture_screen(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                let marks = if include_som {
                    raw_snap
                        .nodes
                        .iter()
                        .enumerate()
                        .map(|(i, n)| SetOfMarkEntry {
                            mark_id: u32::try_from(i + 1).unwrap_or(u32::MAX),
                            node_id: n.node_id.clone(),
                            bounds: n.bounds.clamp(),
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let capture = finalize_screen_capture(
                    &self.inner.policy,
                    raw_cap.data,
                    raw_cap.mime_type,
                    raw_cap.width,
                    raw_cap.height,
                    marks,
                )
                .map_err(|e| self.policy_err(e))?;
                Ok(vec![json!({
                    "windowId": window_id,
                    "width": capture.width,
                    "height": capture.height,
                    "mimeType": capture.mime_type,
                    "data": base64_encode(&capture.data),
                    "byteLen": capture.data.len(),
                    "blake3": capture.blake3_hex,
                    "coordSpace": capture.coord_space,
                    "setOfMark": capture.set_of_mark,
                    "protocol": COMPUTER_PROTOCOL_TAG,
                    "trust": trust_label(trust),
                    "untrusted": untrusted,
                    "cacheable": false,
                    "snapshotGeneration": self.inner.snapshot_generation,
                })])
            }
            OP_COMPUTER_COMPILE_MACRO => {
                self.consume_action(&session_key)?;
                let app_id = required_str(args, "appId")?;
                let norm_app = self
                    .inner
                    .policy
                    .check_app(app_id)
                    .map_err(|e| self.policy_err(e))?;
                let trace: Vec<ActionTraceEntry> = if let Some(raw_trace) = args.get("trace") {
                    serde_json::from_value(raw_trace.clone()).map_err(|err| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("invalid macro trace payload: {err}"),
                        )
                    })?
                } else {
                    let sessions = self.inner.sessions.lock().map_err(|_| {
                        NgcErrorInfo::new(NgcErrorCode::Internal, "session state lock poisoned")
                    })?;
                    sessions
                        .get(&session_key)
                        .map(|s| s.traces.clone())
                        .unwrap_or_default()
                };
                let compiled = compile_macro(&norm_app, &trace, &self.inner.redactor)
                    .map_err(|e| self.policy_err(e))?;
                Ok(vec![json!({
                    "macro": compiled,
                    "protocol": COMPUTER_PROTOCOL_TAG,
                    "trust": trust_label(trust),
                    "cacheable": false,
                    "snapshotGeneration": self.inner.snapshot_generation,
                })])
            }
            other => Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown computer query operation `{other}`"),
            )),
        }
    }

    async fn run_mutate_op(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> NgcResult<MutateResponse> {
        let principal_id = request
            .ctx
            .as_ref()
            .and_then(|c| c.principal.as_ref())
            .map_or("", |p| p.id.as_str());
        let session_key = Self::session_key(&scope.tenant_id, principal_id, &scope.metadata);
        let (guard, prior_flags) = self.ensure_session_guard(&session_key, &scope)?;
        let cancel_flag = guard.cancellation_flag();
        let req_json = to_json_string(&request)?;
        let args = extract_args_map(&req_json);
        let args_hash =
            blake3_hash(&serde_json::to_vec(&Value::Object(args.clone())).unwrap_or_default());
        let idempotency_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.as_str())
            .filter(|s| !s.is_empty());

        match request.operation.as_str() {
            OP_COMPUTER_ACT => {
                self.consume_action(&session_key)?;
                let window_id = required_str(&args, "windowId")?;
                let action_str = required_str(&args, "action")?;
                let kind = parse_action_kind(action_str)?;
                let node_id = required_str(&args, "nodeId")?.to_owned();
                let text = args.get("text").and_then(Value::as_str).map(str::to_owned);
                let external_egress = args
                    .get("externalEgress")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let accesses_sensitive = args
                    .get("accessesSensitive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let raw_snap = self
                    .inner
                    .driver
                    .snapshot_tree(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                let norm_app = self
                    .inner
                    .policy
                    .check_app(&raw_snap.window.app_id)
                    .map_err(|e| self.policy_err(e))?;
                let target_node = raw_snap
                    .nodes
                    .iter()
                    .find(|n| n.node_id == node_id)
                    .ok_or_else(|| {
                        self.driver_err(crate::driver::DriverError::NodeNotFound {
                            window_id: window_id.to_owned(),
                            node_id: node_id.clone(),
                        })
                    })?;
                if is_secure_node(&target_node.role, target_node.is_secure, &target_node.name)
                    && kind == DesktopActionKind::SetValue
                {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "secure fields require computerTypeSecret with SecretRef (CUA-005)",
                    ));
                }
                let combined_label = format!("{} {}", target_node.name, target_node.description);
                let (effective_flags, escalated) = self
                    .inner
                    .policy
                    .validate_action_gate(&ActionGateRequest {
                        target_label: &combined_label,
                        hotkey: None,
                        is_state_changing: true,
                        accesses_sensitive,
                        external_egress,
                        prior_flags,
                        approval: request.approval.as_ref(),
                        idempotency_key,
                        operation: OP_COMPUTER_ACT,
                        args_hash,
                    })
                    .map_err(|e| self.policy_err(e))?;
                if escalated && let Some(proof) = request.approval.as_ref() {
                    self.check_and_record_approval_replay(&scope.tenant_id, &proof.approval_id)?;
                }
                self.record_session_flags(&session_key, effective_flags);

                guard.check_active().map_err(|e| self.policy_err(e))?;
                let action = DesktopAction {
                    window_id: window_id.to_owned(),
                    node_id: Some(node_id.clone()),
                    kind,
                    text: text.clone(),
                    hotkey: None,
                    coordinates: None,
                };
                let result_val = if request.dry_run {
                    json!({
                        "applied": false,
                        "dryRun": true,
                        "windowId": window_id,
                        "appId": norm_app,
                        "nodeId": node_id,
                        "ruleOfTwoRiskScore": effective_flags.risk_score(),
                        "escalated": escalated,
                        "cacheable": false,
                    })
                } else {
                    let res = self
                        .inner
                        .driver
                        .perform_action(&action, &cancel_flag)
                        .await
                        .map_err(|e| self.driver_err(e))?;
                    self.record_trace(
                        &session_key,
                        ActionTraceEntry {
                            op: OP_COMPUTER_ACT.to_owned(),
                            app_id: norm_app.clone(),
                            window_id: window_id.to_owned(),
                            node_id: Some(node_id),
                            node_role: Some(target_node.role.clone()),
                            node_label: Some(target_node.name.clone()),
                            action_kind: action_str.to_ascii_lowercase(),
                            text_literal: text,
                            hotkey: None,
                            secret_ref: None,
                            destructive: is_destructive_label(&combined_label),
                            succeeded: res.applied,
                        },
                    );
                    json!({
                        "applied": res.applied,
                        "message": self.inner.redactor.redact_text(&res.message),
                        "windowId": window_id,
                        "appId": norm_app,
                        "ruleOfTwoRiskScore": effective_flags.risk_score(),
                        "escalated": escalated,
                        "protocol": COMPUTER_PROTOCOL_TAG,
                        "trust": trust_label(self.inner.policy.trust_tier),
                        "cacheable": false,
                        "snapshotGeneration": self.inner.snapshot_generation,
                    })
                };
                wrap_mutate_response(result_val, request.dry_run)
            }
            OP_COMPUTER_TYPE_SECRET => {
                self.consume_action(&session_key)?;
                // Reject any plaintext secret parameter unconditionally (`CUA-005`, `INV-15`).
                for forbidden_key in ["value", "secret", "password", "text", "plaintext"] {
                    if args.contains_key(forbidden_key) {
                        return Err(self.policy_err(ComputerPolicyError::InvalidSecretRef {
                            reason: format!(
                                "plaintext argument `{forbidden_key}` is forbidden; pass `secretRef` only"
                            ),
                        }));
                    }
                }
                let window_id = required_str(&args, "windowId")?;
                let node_id = required_str(&args, "nodeId")?;
                let secret_ref_raw = required_str(&args, "secretRef")?;
                let raw_snap = self
                    .inner
                    .driver
                    .snapshot_tree(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                let norm_app = self
                    .inner
                    .policy
                    .check_app(&raw_snap.window.app_id)
                    .map_err(|e| self.policy_err(e))?;
                // Verify target exists AND is a secure field BEFORE resolving secret material (`CUA-005`).
                let target_node = raw_snap
                    .nodes
                    .iter()
                    .find(|n| n.node_id == node_id)
                    .ok_or_else(|| {
                        self.driver_err(crate::driver::DriverError::NodeNotFound {
                            window_id: window_id.to_owned(),
                            node_id: node_id.to_owned(),
                        })
                    })?;
                if !is_secure_node(&target_node.role, target_node.is_secure, &target_node.name) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "computerTypeSecret target node is not a secure password/OTP/PIN field (CUA-005)",
                    ));
                }
                let combined_label = format!("{} {}", target_node.name, target_node.description);
                let (effective_flags, escalated) = self
                    .inner
                    .policy
                    .validate_action_gate(&ActionGateRequest {
                        target_label: &combined_label,
                        hotkey: None,
                        is_state_changing: true,
                        accesses_sensitive: true,
                        external_egress: false,
                        prior_flags,
                        approval: request.approval.as_ref(),
                        idempotency_key,
                        operation: OP_COMPUTER_TYPE_SECRET,
                        args_hash,
                    })
                    .map_err(|e| self.policy_err(e))?;
                if escalated && let Some(proof) = request.approval.as_ref() {
                    self.check_and_record_approval_replay(&scope.tenant_id, &proof.approval_id)?;
                }
                let (parsed_ref, secret_val) = self.resolve_secret(secret_ref_raw)?;
                self.record_session_flags(&session_key, effective_flags);

                guard.check_active().map_err(|e| self.policy_err(e))?;
                let result_val = if request.dry_run {
                    json!({
                        "applied": false,
                        "dryRun": true,
                        "secretRef": parsed_ref.to_string(),
                        "redacted": true,
                        "ruleOfTwoRiskScore": effective_flags.risk_score(),
                        "escalated": escalated,
                        "cacheable": false,
                    })
                } else {
                    let res = self
                        .inner
                        .driver
                        .type_secret(window_id, node_id, &secret_val, &cancel_flag)
                        .await
                        .map_err(|e| self.driver_err(e))?;
                    self.record_trace(
                        &session_key,
                        ActionTraceEntry {
                            op: OP_COMPUTER_TYPE_SECRET.to_owned(),
                            app_id: norm_app.clone(),
                            window_id: window_id.to_owned(),
                            node_id: Some(node_id.to_owned()),
                            node_role: Some(target_node.role.clone()),
                            node_label: Some(target_node.name.clone()),
                            action_kind: "type_secret".to_owned(),
                            text_literal: None,
                            hotkey: None,
                            secret_ref: Some(parsed_ref.to_string()),
                            destructive: false,
                            succeeded: res.applied,
                        },
                    );
                    json!({
                        "applied": res.applied,
                        "windowId": window_id,
                        "appId": norm_app,
                        "nodeId": node_id,
                        "secretRef": parsed_ref.to_string(),
                        "redacted": true,
                        "ruleOfTwoRiskScore": effective_flags.risk_score(),
                        "escalated": escalated,
                        "protocol": COMPUTER_PROTOCOL_TAG,
                        "trust": trust_label(self.inner.policy.trust_tier),
                        "cacheable": false,
                        "snapshotGeneration": self.inner.snapshot_generation,
                    })
                };
                wrap_mutate_response(result_val, request.dry_run)
            }
            OP_COMPUTER_PRESS_HOTKEY => {
                self.consume_action(&session_key)?;
                let window_id = required_str(&args, "windowId")?;
                let hotkey = required_str(&args, "hotkey")?;
                let external_egress = args
                    .get("externalEgress")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let raw_snap = self
                    .inner
                    .driver
                    .snapshot_tree(window_id, &cancel_flag)
                    .await
                    .map_err(|e| self.driver_err(e))?;
                let norm_app = self
                    .inner
                    .policy
                    .check_app(&raw_snap.window.app_id)
                    .map_err(|e| self.policy_err(e))?;
                let (effective_flags, escalated) = self
                    .inner
                    .policy
                    .validate_action_gate(&ActionGateRequest {
                        target_label: "",
                        hotkey: Some(hotkey),
                        is_state_changing: true,
                        accesses_sensitive: false,
                        external_egress,
                        prior_flags,
                        approval: request.approval.as_ref(),
                        idempotency_key,
                        operation: OP_COMPUTER_PRESS_HOTKEY,
                        args_hash,
                    })
                    .map_err(|e| self.policy_err(e))?;
                if escalated && let Some(proof) = request.approval.as_ref() {
                    self.check_and_record_approval_replay(&scope.tenant_id, &proof.approval_id)?;
                }
                self.record_session_flags(&session_key, effective_flags);

                guard.check_active().map_err(|e| self.policy_err(e))?;
                let action = DesktopAction {
                    window_id: window_id.to_owned(),
                    node_id: None,
                    kind: DesktopActionKind::PressHotkey,
                    text: None,
                    hotkey: Some(hotkey.to_owned()),
                    coordinates: None,
                };
                let result_val = if request.dry_run {
                    json!({
                        "applied": false,
                        "dryRun": true,
                        "windowId": window_id,
                        "hotkey": hotkey,
                        "destructive": is_destructive_hotkey(hotkey),
                        "escalated": escalated,
                        "cacheable": false,
                    })
                } else {
                    let res = self
                        .inner
                        .driver
                        .perform_action(&action, &cancel_flag)
                        .await
                        .map_err(|e| self.driver_err(e))?;
                    self.record_trace(
                        &session_key,
                        ActionTraceEntry {
                            op: OP_COMPUTER_PRESS_HOTKEY.to_owned(),
                            app_id: norm_app.clone(),
                            window_id: window_id.to_owned(),
                            node_id: None,
                            node_role: None,
                            node_label: None,
                            action_kind: "press_hotkey".to_owned(),
                            text_literal: None,
                            hotkey: Some(hotkey.to_owned()),
                            secret_ref: None,
                            destructive: is_destructive_hotkey(hotkey),
                            succeeded: res.applied,
                        },
                    );
                    json!({
                        "applied": res.applied,
                        "message": self.inner.redactor.redact_text(&res.message),
                        "windowId": window_id,
                        "appId": norm_app,
                        "hotkey": hotkey,
                        "ruleOfTwoRiskScore": effective_flags.risk_score(),
                        "escalated": escalated,
                        "protocol": COMPUTER_PROTOCOL_TAG,
                        "trust": trust_label(self.inner.policy.trust_tier),
                        "cacheable": false,
                        "snapshotGeneration": self.inner.snapshot_generation,
                    })
                };
                wrap_mutate_response(result_val, request.dry_run)
            }
            other => Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown computer mutation operation `{other}`"),
            )),
        }
    }
}

impl Connector for ComputerConnector {
    fn describe(
        &self,
        request: DescribeRequest,
        _scope: CallScope,
    ) -> impl Future<Output = NgcResult<DescribeResponse>> + Send {
        let inner = Arc::clone(&self.inner);
        async move {
            if !request.known_spec_hash.is_empty()
                && ct_eq(
                    request.known_spec_hash.as_bytes(),
                    inner.spec_hash.as_bytes(),
                )
            {
                return Ok(DescribeResponse {
                    not_modified: true,
                    description: None,
                });
            }
            let trust_str = trust_label(inner.policy.trust_tier).to_owned();
            let make_ann = || {
                let mut ann = HashMap::new();
                ann.insert("gap.protocol".to_owned(), COMPUTER_PROTOCOL_TAG.to_owned());
                ann.insert("gap.trust".to_owned(), trust_str.clone());
                ann.insert("gap.cacheable".to_owned(), "false".to_owned());
                ann.insert(
                    "gap.untrusted".to_owned(),
                    (!matches!(inner.policy.trust_tier, TrustTier::T0)).to_string(),
                );
                ann
            };
            let op_desc = |name: &str, kind: OpKind, desc: &str, se: SideEffectHint, idem: bool| {
                OperationDescriptor {
                    name: name.to_owned(),
                    kind: kind as i32,
                    description: desc.to_owned(),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: se as i32,
                    idempotent_hint: idem,
                    supports_dry_run: kind == OpKind::Mutation,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: make_ann(),
                }
            };
            let operations = vec![
                op_desc(
                    OP_COMPUTER_LIST_WINDOWS,
                    OpKind::Query,
                    "List visible windows belonging to allowlisted applications.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_COMPUTER_SNAPSHOT_TREE,
                    OpKind::Query,
                    "Snapshot semantic accessibility tree (or incremental diff).",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_COMPUTER_FIND_NODES,
                    OpKind::Query,
                    "Find accessibility nodes by role, label, or focus.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_COMPUTER_CAPTURE_SCREEN,
                    OpKind::Query,
                    "Capture opt-in bounded non-cacheable screenshot with BLAKE3 digest.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_COMPUTER_COMPILE_MACRO,
                    OpKind::Query,
                    "Compile verified action traces into deterministic replayable macros.",
                    SideEffectHint::SeNone,
                    true,
                ),
                op_desc(
                    OP_COMPUTER_ACT,
                    OpKind::Mutation,
                    "Perform a non-secret accessibility action subject to CUA-006 approvals.",
                    SideEffectHint::SeReversible,
                    false,
                ),
                op_desc(
                    OP_COMPUTER_TYPE_SECRET,
                    OpKind::Mutation,
                    "Enter a vault-resolved SecretRef into a secure field without exposing it.",
                    SideEffectHint::SeReversible,
                    false,
                ),
                op_desc(
                    OP_COMPUTER_PRESS_HOTKEY,
                    OpKind::Mutation,
                    "Press a keyboard shortcut subject to destructive hotkey gating.",
                    SideEffectHint::SeReversible,
                    false,
                ),
            ];
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: inner.connector_id.clone(),
                    connector_version: inner.connector_version.clone(),
                    ngc_version: NGC_WIRE_VERSION.to_owned(),
                    protocol: Protocol::Custom as i32,
                    spec_hash: inner.spec_hash.clone(),
                    capabilities: Some(Capabilities {
                        foreach_batch: false,
                        dry_run: true,
                        ..Capabilities::default()
                    }),
                    limits: None,
                    schema_sdl: SCHEMA_SDL.to_owned(),
                    operations,
                    meta: None,
                    auth: None,
                }),
            })
        }
    }

    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send {
        let this = self.clone();
        async move {
            let op = request.operation.clone();
            let principal_id = request
                .ctx
                .as_ref()
                .and_then(|c| c.principal.as_ref())
                .map(|p| p.id.clone())
                .unwrap_or_default();
            let base_args = match request.arguments.as_ref() {
                Some(st) => {
                    let s = to_json_string(st)?;
                    serde_json::from_str::<Value>(&s)
                        .ok()
                        .and_then(|v| match v {
                            Value::Object(map) => Some(map),
                            _ => None,
                        })
                        .unwrap_or_default()
                }
                None => serde_json::Map::new(),
            };
            if request.foreach.is_empty() {
                let single_set = VariableSet {
                    index: 0,
                    values: request.arguments,
                };
                let rows = this
                    .run_query_op(&op, &base_args, &principal_id, &scope)
                    .await?;
                let wrapper = json!({ "rows": rows });
                let chunk: RowSetChunk = from_json_str(&wrapper.to_string())?;
                let run = foreach(
                    vec![single_set],
                    ForeachConfig::new(1, 1),
                    &scope,
                    move |_| std::future::ready(Ok(vec![Ok(chunk.rows.clone())])),
                )?;
                return Ok(run.into_query_stream());
            }
            let sets = request.foreach;
            let scope_owned = scope.clone();
            let run = foreach(sets, ForeachConfig::new(16, 1), &scope, move |batch| {
                let this = this.clone();
                let op = op.clone();
                let principal_id = principal_id.clone();
                let base_args = base_args.clone();
                let scope = scope_owned.clone();
                async move {
                    let mut results = Vec::with_capacity(batch.len());
                    for item in batch {
                        let res = match to_json_string(&item) {
                            Ok(json_str) => {
                                let mut merged = base_args.clone();
                                if let Ok(Value::Object(item_map)) =
                                    serde_json::from_str::<Value>(&json_str)
                                {
                                    // `foreach` yields unwrapped `VariableSet.values` structs;
                                    // fall back to `"values"` if a wrapper object is present.
                                    if item_map.contains_key("values")
                                        && item_map.len() <= 2
                                        && let Some(Value::Object(inner)) = item_map.get("values")
                                    {
                                        for (k, v) in inner {
                                            merged.insert(k.clone(), v.clone());
                                        }
                                    } else {
                                        for (k, v) in item_map {
                                            merged.insert(k, v);
                                        }
                                    }
                                }
                                this.run_query_op(&op, &merged, &principal_id, &scope)
                                    .await
                                    .and_then(|rows| {
                                        let wrapper = json!({ "rows": rows });
                                        let chunk: RowSetChunk =
                                            from_json_str(&wrapper.to_string())?;
                                        Ok(chunk.rows)
                                    })
                            }
                            Err(err) => Err(err),
                        };
                        results.push(res);
                    }
                    Ok(results)
                }
            })?;
            Ok(run.into_query_stream())
        }
    }

    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<MutateResponse>> + Send {
        let this = self.clone();
        async move { this.run_mutate_op(request, scope).await }
    }

    fn health(
        &self,
        _request: HealthRequest,
        _scope: CallScope,
    ) -> impl Future<Output = NgcResult<HealthResponse>> + Send {
        let inner = Arc::clone(&self.inner);
        async move {
            let status = if inner.kill_switch.is_triggered() {
                ServingStatus::NotServing
            } else if inner.driver.health_check().await.unwrap_or(false) {
                ServingStatus::Serving
            } else {
                ServingStatus::Degraded
            };
            Ok(HealthResponse {
                status: status as i32,
                version: NGC_WIRE_VERSION.to_owned(),
                details: None,
            })
        }
    }
}

fn trust_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

fn is_vault_miss(err: &VaultError) -> bool {
    matches!(err, VaultError::NotFound { .. })
}

fn required_str<'a>(args: &'a serde_json::Map<String, Value>, key: &str) -> NgcResult<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("missing or invalid string argument `{key}`"),
            )
        })
}

fn extract_args_map(req_json: &str) -> serde_json::Map<String, Value> {
    extract_root_object(req_json, "arguments")
}

fn extract_root_object(json_str: &str, field: &str) -> serde_json::Map<String, Value> {
    match serde_json::from_str::<Value>(json_str) {
        Ok(Value::Object(mut root)) => match root.remove(field) {
            Some(Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        },
        _ => serde_json::Map::new(),
    }
}

fn parse_action_kind(raw: &str) -> NgcResult<DesktopActionKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "click" => Ok(DesktopActionKind::Click),
        "double_click" | "doubleclick" => Ok(DesktopActionKind::DoubleClick),
        "focus" => Ok(DesktopActionKind::Focus),
        "set_value" | "setvalue" | "type" => Ok(DesktopActionKind::SetValue),
        "scroll" => Ok(DesktopActionKind::Scroll),
        "select" => Ok(DesktopActionKind::Select),
        other => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unsupported desktop action `{other}`"),
        )),
    }
}

fn wrap_mutate_response(result_val: Value, dry_run: bool) -> NgcResult<MutateResponse> {
    let wrapper = json!({ "result": result_val });
    let mut resp: MutateResponse = from_json_str(&wrapper.to_string())?;
    resp.outcome = if dry_run {
        MutationOutcome::OutcomeDryRun as i32
    } else {
        MutationOutcome::OutcomeApplied as i32
    };
    Ok(resp)
}
