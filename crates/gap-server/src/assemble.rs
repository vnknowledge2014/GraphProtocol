//! Configuration loading (`ServerFile`), deterministic branch UID derivation, and gateway assembly
//! (`ARC-002`, `ARC-007`, `OPS-001`, `OPS-003`, `INV-01`, `INV-15`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use gap_agui::{AgUiConfig, AgUiFacade, MAX_AGUI_REQUEST_BYTES};
#[allow(unused_imports)]
use gap_core::config::{
    BranchAuthKind, BranchAuthSpec, BranchProtocol, BranchSpec, ConfigError, GapConfig,
    McpBranchSpec, McpTransportKind, OpenApiBranchSpec, Profile, SecretRef,
};
use gap_core::decision::DecisionEvaluationService;
use gap_core::error::{ErrorCode, NgcErrorInfo};
use gap_core::ids::{BranchId, BranchUid};
use gap_core::joingraph::JoinGraph;
use gap_core::secret::SecretString;
use gap_core::snapshot::{BranchDescriptor, BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
use gap_core::traits::{BoxFuture, Embedder};
use gap_exec::{BranchClient, ConnectorRegistry, ConnectorRegistryHandle, ExecLimits};
use gap_mcp::inbound::{
    AllVisible, DEFAULT_MAX_REQUEST_BYTES, FacadeConfig, FacadeConfigError, HARD_MAX_REQUEST_BYTES,
    HideT2, McpFacade, Visibility,
};
use gap_mcp::outbound::error::McpError;
use gap_mcp::outbound::launch::{AllowedBinary, LaunchPolicy, spawn_stdio};
use gap_mcp::outbound::transport::http::{
    HttpPost, HttpReply, HttpRequest, HttpTransport, ReqwestPost,
};
use gap_mcp::outbound::{McpConfig, McpConnector};
#[cfg(feature = "adapter-openapi")]
use gap_ngc_openapi::auth::ValidatedBaseUrl;
#[cfg(feature = "adapter-openapi")]
use gap_ngc_openapi::connector::{DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_PAGE_SIZE};
#[cfg(feature = "adapter-openapi")]
use gap_ngc_openapi::upstream::DEFAULT_MAX_UPSTREAM_BODY_BYTES;
#[cfg(feature = "adapter-openapi")]
use gap_ngc_openapi::{
    ApiKeyLocation, AuthConfig as OpenApiAuthConfig, HttpUpstream, OpenApiConfig, OpenApiConnector,
    StaticCredentialSource,
};
use gap_ngc_sdk::connector::Connector;
use gap_ngc_sdk::core::{ServerConfig as SdkServerConfig, ServerCore};
use gap_ngc_sdk::testing::in_memory_grpc;
use gap_plan::{PlanCache, PlanCacheConfig};
use gap_proto::ngc::v1::{ConnectorDescription, DescribeRequest};
use gap_snapshot::publisher::{PublishOptions, PublisherActor};
use gap_snapshot::{
    BranchInput, CachedSnapshotMetadata, CompositionWarning, PublishError, SnapshotCache,
    SnapshotCacheConfig, SnapshotCacheError, SnapshotCacheKey, SnapshotCacheMiss,
    SnapshotCacheSignature, SnapshotCacheSigner, SnapshotCacheVerifier, SnapshotHandle,
    compose_with_active_joins,
};
#[cfg(feature = "http3")]
use gap_transport::Http3TlsConfig;
use gap_transport::config::HARD_MAX_DEADLINE;
use gap_transport::{
    ApiKeyRecord, AppState, ConfigValidationError, DEFAULT_MAX_DEADLINE, ResponseCache,
    ResponseCacheConfig as TransportResponseCacheConfig, TcpTlsConfig, TransportConfig,
    TransportEngine, TransportMetrics,
};
use http::header::{HeaderName, HeaderValue};
use thiserror::Error;

use crate::embed_wiring::{
    ConfiguredEmbedders, EmbedWiringError, build_configured_embedders,
    precompute_snapshot_embeddings,
};
use crate::wiring_s1::{S1WiringConfig, WiredS1Discovery, wire_s1_discovery};

/// Opaque guard keeping background connector tasks or child processes alive for the lifetime of [`Assembled`].
pub type BranchKeepAlive = Box<dyn Send + Sync + 'static>;

/// Forbidden HTTP headers that an outbound `ApiKey` header configuration must never override (`CMP-030`, `CMP-031`).
const FORBIDDEN_AUTH_HEADERS: &[&str] =
    &["host", "content-length", "transfer-encoding", "connection"];

/// Startup failure while reading or validating `gap.toml` and its referenced local files (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServerConfigError {
    /// Core `gap.toml` parse, environment override, or schema range validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A file referenced by a branch entry (such as `branches[i].openapi.spec`) is missing or unreadable.
    #[error("invalid branch file at `{field_path}` (`{resolved_path}`): {reason}")]
    BranchFile {
        /// Configuration key path naming the offending branch field (e.g. `branches[0].openapi.spec`).
        field_path: String,
        /// Resolved filesystem path relative to the `gap.toml` directory.
        resolved_path: String,
        /// Sanitized I/O failure description (never contains file contents or secrets).
        reason: String,
    },
    /// Two branches resolved to the same [`BranchUid`].
    #[error("duplicate resolved branch uid `{uid}` at `{field_path}`")]
    DuplicateBranchUid {
        /// Offending branch key path.
        field_path: String,
        /// Colliding branch UUIDv7.
        uid: BranchUid,
    },
}

/// Validated `gap.toml` paired with its base directory and pre-read OpenAPI specification bytes.
#[derive(Clone)]
pub struct ServerFile {
    config: GapConfig,
    config_path: PathBuf,
    base_dir: PathBuf,
    openapi_documents: BTreeMap<BranchId, Vec<u8>>,
    env_overrides: Option<BTreeMap<String, String>>,
    secret_redactor: Arc<gap_sec::vault::Redactor>,
}

impl fmt::Debug for ServerFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerFile")
            .field("config_path", &self.config_path)
            .field("base_dir", &self.base_dir)
            .field("profile", &self.config.profile)
            .field("branches", &self.config.branches.len())
            .field("openapi_documents", &self.openapi_documents.len())
            .finish_non_exhaustive()
    }
}

fn is_runtime_helper_gap_env(key: &str) -> bool {
    matches!(
        key,
        "GAP_CONFIG"
            | "GAP_DRIFT_POLL_INTERVAL_MS"
            | "GAP_PEER_SUBJECT_ASSERTION"
            | "GAP_WORKER_NO_NETWORK"
    ) || key.starts_with("GAP_VAULT_")
}

impl ServerFile {
    /// Loads `gap.toml` from `path` with process `GAP_*` environment overrides and verifies all
    /// referenced branch files exist and are readable.
    ///
    /// # Errors
    ///
    /// Returns [`ServerConfigError`] if `gap.toml` cannot be read/validated or any referenced OpenAPI
    /// document is missing or unreadable.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ServerConfigError> {
        let path_ref = path.as_ref();
        let raw_toml = fs::read_to_string(path_ref).map_err(|err| ConfigError::Io {
            path: path_ref.display().to_string(),
            reason: err.kind().to_string(),
        })?;
        let proc_vars: Vec<(String, String)> = std::env::vars()
            .filter(|(k, _)| !is_runtime_helper_gap_env(k))
            .collect();
        let config = GapConfig::from_toml_and_env(
            &raw_toml,
            proc_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )?;
        Self::from_loaded(path_ref, config, None)
    }

    /// Loads `gap.toml` from `path` using an explicit `env_vars` iterator for both `GAP_*` scalar
    /// overrides and `env://` [`SecretRef`] resolution (used for deterministic tests without mutating
    /// process environment variables).
    ///
    /// # Errors
    ///
    /// Returns [`ServerConfigError`] if loading, overriding, or branch-file verification fails.
    pub fn load_with_env<I, K, V>(
        path: impl AsRef<Path>,
        env_vars: I,
    ) -> Result<Self, ServerConfigError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let path_ref = path.as_ref();
        let env_map: BTreeMap<String, String> = env_vars
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let raw_toml = fs::read_to_string(path_ref).map_err(|err| ConfigError::Io {
            path: path_ref.display().to_string(),
            reason: err.kind().to_string(),
        })?;
        let config = GapConfig::from_toml_and_env(
            &raw_toml,
            env_map
                .iter()
                .filter(|(k, _)| !is_runtime_helper_gap_env(k))
                .map(|(k, v)| (k.as_str(), v.as_str())),
        )?;
        Self::from_loaded(path_ref, config, Some(env_map))
    }

    /// Wraps an in-memory [`GapConfig`] anchored to `base_dir` for state/file resolution (`FED-013`).
    ///
    /// # Errors
    ///
    /// Returns [`ServerConfigError`] if configuration validation, duplicate branch UID checks, or any
    /// referenced branch file validation fails.
    pub fn from_config_in_dir(
        config: GapConfig,
        base_dir: PathBuf,
    ) -> Result<Self, ServerConfigError> {
        config.validate()?;
        let effective_base = if base_dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            base_dir
        };
        let config_path = effective_base.join("gap.toml");
        Self::from_loaded_in_dir(config_path, effective_base, config, None)
    }

    /// Wraps an in-memory [`GapConfig`] anchored to `base_dir` with explicit `env://` overrides
    /// without mutating process environment variables (`FED-013`, `INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`ServerConfigError`] if configuration validation, duplicate branch UID checks, or any
    /// referenced branch file validation fails.
    pub fn from_config_in_dir_with_env(
        config: GapConfig,
        base_dir: PathBuf,
        env_overrides: BTreeMap<String, String>,
    ) -> Result<Self, ServerConfigError> {
        config.validate()?;
        let effective_base = if base_dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            base_dir
        };
        let config_path = effective_base.join("gap.toml");
        Self::from_loaded_in_dir(config_path, effective_base, config, Some(env_overrides))
    }

    fn from_loaded(
        path_ref: &Path,
        config: GapConfig,
        env_overrides: Option<BTreeMap<String, String>>,
    ) -> Result<Self, ServerConfigError> {
        let config_path = path_ref.to_path_buf();
        let base_dir = match path_ref.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        Self::from_loaded_in_dir(config_path, base_dir, config, env_overrides)
    }

    fn from_loaded_in_dir(
        config_path: PathBuf,
        base_dir: PathBuf,
        config: GapConfig,
        env_overrides: Option<BTreeMap<String, String>>,
    ) -> Result<Self, ServerConfigError> {
        let mut seen_uids = BTreeSet::new();
        let mut openapi_documents = BTreeMap::new();

        for (idx, branch) in config.branches.iter().enumerate() {
            let uid = branch.uid.unwrap_or_else(|| derive_branch_uid(&branch.id));
            if !seen_uids.insert(uid) {
                return Err(ServerConfigError::DuplicateBranchUid {
                    field_path: format!("branches[{idx}].uid"),
                    uid,
                });
            }

            if branch.protocol == BranchProtocol::Openapi {
                let field_path = format!("branches[{idx}].openapi.spec");
                let Some(openapi) = branch.openapi.as_ref() else {
                    return Err(ServerConfigError::Config(ConfigError::InvalidEntry {
                        path: format!("branches[{idx}].openapi"),
                        reason: "missing `[branches.openapi]` table".to_owned(),
                    }));
                };
                let spec_ref = Path::new(&openapi.spec);
                let is_abs = spec_ref.is_absolute();
                let resolved = if is_abs {
                    spec_ref.to_path_buf()
                } else {
                    base_dir.join(spec_ref)
                };
                let resolved_path = resolved.display().to_string();

                let sym_meta = fs::symlink_metadata(&resolved).map_err(|err| {
                    ServerConfigError::BranchFile {
                        field_path: field_path.clone(),
                        resolved_path: resolved_path.clone(),
                        reason: err.kind().to_string(),
                    }
                })?;
                if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
                    return Err(ServerConfigError::BranchFile {
                        field_path,
                        resolved_path,
                        reason: "path must be a regular non-symlink file".to_owned(),
                    });
                }
                let max_spec_bytes = config.limits.max_request_body_bytes.max(16 * 1024 * 1024);
                if sym_meta.len() > max_spec_bytes {
                    return Err(ServerConfigError::BranchFile {
                        field_path,
                        resolved_path,
                        reason: format!(
                            "OpenAPI spec size {} exceeds cap ({max_spec_bytes} bytes)",
                            sym_meta.len()
                        ),
                    });
                }
                let canonical_target =
                    fs::canonicalize(&resolved).map_err(|err| ServerConfigError::BranchFile {
                        field_path: field_path.clone(),
                        resolved_path: resolved_path.clone(),
                        reason: err.kind().to_string(),
                    })?;
                if !is_abs {
                    let canonical_base = fs::canonicalize(&base_dir).map_err(|err| {
                        ServerConfigError::BranchFile {
                            field_path: field_path.clone(),
                            resolved_path: resolved_path.clone(),
                            reason: err.kind().to_string(),
                        }
                    })?;
                    if !canonical_target.starts_with(&canonical_base) {
                        return Err(ServerConfigError::BranchFile {
                            field_path,
                            resolved_path,
                            reason: "relative OpenAPI spec escapes config base directory"
                                .to_owned(),
                        });
                    }
                }
                let bytes =
                    fs::read(&canonical_target).map_err(|err| ServerConfigError::BranchFile {
                        field_path,
                        resolved_path,
                        reason: err.kind().to_string(),
                    })?;
                openapi_documents.insert(branch.id.clone(), bytes);
            }
        }

        Ok(Self {
            config,
            config_path,
            base_dir,
            openapi_documents,
            env_overrides,
            secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
        })
    }

    /// Returns the shared gateway [`gap_sec::vault::Redactor`] that automatically registers every
    /// secret resolved through this [`ServerFile`] (`SEC-041`, `ADR-034`, `INV-15`).
    #[must_use]
    pub const fn secret_redactor(&self) -> &Arc<gap_sec::vault::Redactor> {
        &self.secret_redactor
    }

    /// Borrows the validated [`GapConfig`].
    #[must_use]
    pub const fn config(&self) -> &GapConfig {
        &self.config
    }

    /// Path to the loaded `gap.toml` file.
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Directory against which relative branch file paths are resolved.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Pre-validated OpenAPI specification document bytes for `branch_id`, if it is an OpenAPI branch.
    #[must_use]
    pub fn openapi_document(&self, branch_id: &BranchId) -> Option<&[u8]> {
        self.openapi_documents.get(branch_id).map(Vec::as_slice)
    }

    pub(crate) fn env_overrides_clone(&self) -> Option<BTreeMap<String, String>> {
        self.env_overrides.clone()
    }

    pub(crate) fn config_mut(&mut self) -> &mut GapConfig {
        &mut self.config
    }

    pub(crate) fn set_base_dir(&mut self, base_dir: PathBuf) {
        self.base_dir = if base_dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            base_dir
        };
    }

    pub(crate) fn extend_env_overrides(&mut self, extra: BTreeMap<String, String>) {
        if extra.is_empty() {
            return;
        }
        self.env_overrides
            .get_or_insert_with(BTreeMap::new)
            .extend(extra);
    }

    /// Resolves a [`SecretRef`] into a redacted [`SecretString`] without ever echoing secret material
    /// in errors (`SEC-040`, `SEC-041`, `ADR-034`, `INV-15`).
    ///
    /// Enforces Unix `0600` (`mode & 0o077 == 0`) and symlink rejection on `file://` secrets
    /// (`SEC-040`) and registers every resolved secret into [`Self::secret_redactor`].
    ///
    /// # Errors
    ///
    /// Returns [`BranchBuildError::SecretResolution`] when the referenced variable/file is missing,
    /// unreadable, empty, insecurely permissioned, a symlink, or uses an unsupported vault provider.
    pub fn resolve_secret(
        &self,
        secret_ref: &SecretRef,
        field_path: &str,
    ) -> Result<SecretString, BranchBuildError> {
        let reference = secret_ref.to_string();
        match secret_ref {
            SecretRef::Env { var } => {
                let raw = match &self.env_overrides {
                    Some(overrides) => overrides.get(var).cloned(),
                    None => std::env::var(var).ok(),
                };
                let Some(val) = raw else {
                    return Err(BranchBuildError::SecretResolution {
                        field_path: field_path.to_owned(),
                        reference,
                        reason: "environment variable is not set".to_owned(),
                    });
                };
                if val.is_empty() {
                    return Err(BranchBuildError::SecretResolution {
                        field_path: field_path.to_owned(),
                        reference,
                        reason: "environment variable is empty".to_owned(),
                    });
                }
                self.secret_redactor
                    .register_secret(&gap_sec::vault::SecretString::from_slice(&val));
                Ok(SecretString::new(val))
            }
            SecretRef::File { path } => {
                let secret = gap_sec::vault::read_secret_file_strict(Path::new(path)).map_err(
                    |err| {
                        let reason = match err {
                            gap_sec::vault::VaultError::InsecurePermissions { mode, .. } => {
                                format!(
                                    "insecure permissions {mode:04o} on secret file; require 0600 or stricter (SEC-040)"
                                )
                            }
                            gap_sec::vault::VaultError::InvalidKey { .. } => {
                                "secret path is a symlink or not a regular file (SEC-040)"
                                    .to_owned()
                            }
                            gap_sec::vault::VaultError::NotFound { .. } => {
                                "entity not found".to_owned()
                            }
                            other => other.to_string(),
                        };
                        BranchBuildError::SecretResolution {
                            field_path: field_path.to_owned(),
                            reference: reference.clone(),
                            reason,
                        }
                    },
                )?;
                if secret.expose_secret().is_empty() {
                    return Err(BranchBuildError::SecretResolution {
                        field_path: field_path.to_owned(),
                        reference,
                        reason: "secret file is empty".to_owned(),
                    });
                }
                self.secret_redactor.register_secret(&secret);
                Ok(SecretString::new(secret.expose_secret().to_owned()))
            }
            SecretRef::Vault { provider, name } => {
                let resolved = crate::runtime_m8::resolve_vault_reference(
                    self, provider, name, None, field_path, &reference,
                )?;
                self.secret_redactor
                    .register_secret(&gap_sec::vault::SecretString::from_slice(
                        resolved.expose_secret(),
                    ));
                Ok(resolved)
            }
        }
    }
}

/// Derives a deterministic RFC 9562 UUIDv7 [`BranchUid`] from `id` via domain-separated `blake3` (`Brief §3.1`).
#[must_use]
pub fn derive_branch_uid(id: &BranchId) -> BranchUid {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.branch-uid.v1:");
    hasher.update(id.as_str().as_bytes());
    let digest = *hasher.finalize().as_bytes();

    let mut ts_bytes = [0_u8; 8];
    ts_bytes[2..8].copy_from_slice(&digest[0..6]);
    let unix_ms = u64::from_be_bytes(ts_bytes);

    let mut rand_bytes = [0_u8; 10];
    rand_bytes.copy_from_slice(&digest[6..16]);

    BranchUid::from_unix_ms(unix_ms, rand_bytes)
}

/// Failure building or describing a single branch at startup (`Brief §3.2`, `INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BranchBuildError {
    /// Resolving a [`SecretRef`] failed (`INV-15`: `reference` is the URI scheme/name, never the value).
    #[error("failed to resolve secret `{reference}` for `{field_path}`: {reason}")]
    SecretResolution {
        /// Config path (e.g. `branches[0].openapi.auth.secret`).
        field_path: String,
        /// Redacted secret URI (`env://VAR` / `file:///path` / `secret://...`).
        reference: String,
        /// Sanitized reason.
        reason: String,
    },
    /// Connector construction failed before `Describe`.
    #[error("failed to build connector for branch `{branch_id}`: {reason}")]
    ConnectorInit {
        /// Offending branch slug.
        branch_id: BranchId,
        /// Sanitized diagnostic message.
        reason: String,
    },
    /// Startup `Describe` RPC failed or returned an empty description.
    #[error("startup Describe failed for branch `{branch_id}`: {reason}")]
    Describe {
        /// Offending branch slug.
        branch_id: BranchId,
        /// Sanitized diagnostic message.
        reason: String,
    },
}

/// Runtime artifacts produced for one branch by a [`BranchFactory`] (`Brief §3.2`).
pub struct BranchRuntime {
    /// Multiplexed NGC branch client registered in [`gap_exec::ConnectorRegistry`].
    pub client: Arc<dyn BranchClient>,
    /// Typed in-process [`gap_ngc_sdk::grpc::GrpcClient`] used by task delegation (`CMP-024`, `RUN-082`).
    pub task_client: Option<gap_ngc_sdk::grpc::GrpcClient>,
    /// Object-safe delegated task transport (either gRPC or zero-spawn [`InProcessTaskTransport`](crate::runtime_m8::InProcessTaskTransport)) (`FED-014`).
    pub task_transport: Option<Arc<dyn crate::runtime_m8::TaskStepTransport>>,
    /// Connector `Describe` payload supplied to `gap_snapshot::compose`.
    pub description: ConnectorDescription,
    /// Opaque keep-alive handle retained by [`Assembled`].
    pub handle: BranchKeepAlive,
}

impl fmt::Debug for BranchRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BranchRuntime")
            .field("connector_id", &self.description.connector_id)
            .field("operations", &self.description.operations.len())
            .finish_non_exhaustive()
    }
}

/// Object-safe asynchronous factory constructing one [`BranchRuntime`] per [`BranchSpec`] (`Brief §3.2`).
pub trait BranchFactory: Send + Sync {
    /// Builds and describes `branch` (`branches[branch_index]`).
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        branch_index: usize,
        branch: &'a BranchSpec,
        uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>>;
}

/// `HttpPost` wrapper attaching a sensitive `ApiKey` header to `ReqwestPost` without exposing the secret (`INV-15`).
struct ApiKeyHttpPost {
    inner: ReqwestPost,
    header_name: String,
    secret: SecretString,
}

impl fmt::Debug for ApiKeyHttpPost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyHttpPost")
            .field("inner", &self.inner)
            .field("header_name", &self.header_name)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl HttpPost for ApiKeyHttpPost {
    async fn post(&self, mut req: HttpRequest) -> Result<HttpReply, McpError> {
        req.headers.push((
            self.header_name.clone(),
            self.secret.expose_secret().to_owned(),
        ));
        self.inner.post(req).await
    }

    async fn delete(&self, mut headers: Vec<(String, String)>) -> Result<u16, McpError> {
        headers.push((
            self.header_name.clone(),
            self.secret.expose_secret().to_owned(),
        ));
        self.inner.delete(headers).await
    }
}

#[cfg(feature = "adapter-openapi")]
fn resolve_openapi_auth(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    auth: &BranchAuthSpec,
) -> Result<(OpenApiAuthConfig, StaticCredentialSource), BranchBuildError> {
    let secret_field = format!("branches[{branch_index}].openapi.auth.secret");
    match auth.kind {
        BranchAuthKind::None => Ok((OpenApiAuthConfig::None, StaticCredentialSource::new())),
        BranchAuthKind::Bearer => {
            let Some(secret_ref) = auth.secret.as_ref() else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `{secret_field}` for bearer auth"),
                });
            };
            let secret = server_file.resolve_secret(secret_ref, &secret_field)?;
            let creds =
                StaticCredentialSource::new().with_secret("branch_secret", secret.expose_secret());
            Ok((
                OpenApiAuthConfig::Bearer {
                    credential: "branch_secret".to_owned(),
                },
                creds,
            ))
        }
        BranchAuthKind::ApiKey => {
            let Some(secret_ref) = auth.secret.as_ref() else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `{secret_field}` for api_key auth"),
                });
            };
            let Some(name) = auth.name.as_ref() else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!(
                        "missing `branches[{branch_index}].openapi.auth.name` for api_key auth"
                    ),
                });
            };
            let secret = server_file.resolve_secret(secret_ref, &secret_field)?;
            let creds =
                StaticCredentialSource::new().with_secret("branch_secret", secret.expose_secret());
            Ok((
                OpenApiAuthConfig::ApiKey {
                    location: ApiKeyLocation::Header,
                    name: name.clone(),
                    credential: "branch_secret".to_owned(),
                },
                creds,
            ))
        }
    }
}

#[cfg(feature = "adapter-openapi")]
async fn build_default_openapi_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &OpenApiBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let Some(doc_bytes) = server_file.openapi_document(branch_id) else {
        return Err(BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: "OpenAPI specification bytes were not preloaded".to_owned(),
        });
    };
    let (auth, creds) = resolve_openapi_auth(server_file, branch_index, branch_id, &spec.auth)?;
    let validated_url = ValidatedBaseUrl::parse(
        &spec.base_url,
        auth.has_credentials(),
        spec.allow_insecure_upstream,
    )
    .map_err(|err| BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: err.to_string(),
    })?;
    let upstream = HttpUpstream::new_with_egress(
        validated_url,
        DEFAULT_MAX_UPSTREAM_BODY_BYTES,
        false,
        spec.allow_insecure_upstream,
        &[],
    )
    .map_err(|err| BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: err.to_string(),
    })?;
    let approval_vk = crate::runtime_m8::load_approval_verifying_key(
        server_file,
        branch_id,
        server_file.secret_redactor(),
    )?;
    let cfg = OpenApiConfig {
        connector_id: branch_id.to_string(),
        base_url: spec.base_url.clone(),
        auth,
        allow_insecure_upstream: spec.allow_insecure_upstream,
        request_timeout: Duration::from_millis(server_file.config().limits.request_deadline_ms),
        max_in_flight: spec.max_in_flight.unwrap_or(DEFAULT_MAX_IN_FLIGHT),
        max_page_size: spec.max_page_size.unwrap_or(DEFAULT_MAX_PAGE_SIZE),
        max_response_bytes: server_file.config().limits.max_response_body_bytes,
        enable_mutations: true,
        approval_verifying_key: Some(approval_vk),
        ..OpenApiConfig::default()
    };
    let connector = OpenApiConnector::from_document_bytes(doc_bytes, cfg, &creds, upstream)
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: err.to_string(),
        })?;
    wrap_connector_with_redactor(branch_id, connector, server_file.secret_redactor()).await
}

async fn build_default_mcp_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &McpBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let mut mcp_cfg = McpConfig {
        connector_id: branch_id.to_string(),
        call_timeout: Duration::from_millis(server_file.config().limits.request_deadline_ms),
        max_response_bytes: server_file.config().limits.max_response_body_bytes,
        ..McpConfig::default()
    };
    let approval_vk = crate::runtime_m8::load_approval_verifying_key(
        server_file,
        branch_id,
        server_file.secret_redactor(),
    )?;

    match spec.transport {
        McpTransportKind::Http => {
            let Some(url) = spec.url.as_deref() else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `branches[{branch_index}].mcp.url`"),
                });
            };
            let secret_field = format!("branches[{branch_index}].mcp.auth.secret");
            match spec.auth.kind {
                BranchAuthKind::None => {
                    let post =
                        ReqwestPost::new_with_egress_allow(url, None, spec.allow_insecure, &[])
                            .map_err(|err| BranchBuildError::ConnectorInit {
                                branch_id: branch_id.clone(),
                                reason: err.to_string(),
                            })?;
                    let transport = Arc::new(HttpTransport::new(post, mcp_cfg.max_frame_bytes));
                    let connector = McpConnector::new(transport, mcp_cfg)
                        .map_err(|err| BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: err.to_string(),
                        })?
                        .with_approval_verifying_key(approval_vk);
                    wrap_connector_with_redactor(
                        branch_id,
                        connector,
                        server_file.secret_redactor(),
                    )
                    .await
                }
                BranchAuthKind::Bearer => {
                    let Some(secret_ref) = spec.auth.secret.as_ref() else {
                        return Err(BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: format!("missing `{secret_field}` for bearer auth"),
                        });
                    };
                    let secret = server_file.resolve_secret(secret_ref, &secret_field)?;
                    mcp_cfg.redact.push(secret.expose_secret().to_owned());
                    let post = ReqwestPost::new_with_egress_allow(
                        url,
                        Some(secret),
                        spec.allow_insecure,
                        &[],
                    )
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: err.to_string(),
                    })?;
                    let transport = Arc::new(HttpTransport::new(post, mcp_cfg.max_frame_bytes));
                    let connector = McpConnector::new(transport, mcp_cfg)
                        .map_err(|err| BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: err.to_string(),
                        })?
                        .with_approval_verifying_key(approval_vk);
                    wrap_connector_with_redactor(
                        branch_id,
                        connector,
                        server_file.secret_redactor(),
                    )
                    .await
                }
                BranchAuthKind::ApiKey => {
                    let Some(secret_ref) = spec.auth.secret.as_ref() else {
                        return Err(BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: format!("missing `{secret_field}` for api_key auth"),
                        });
                    };
                    let Some(raw_header_name) = spec.auth.name.as_ref() else {
                        return Err(BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: format!(
                                "missing `branches[{branch_index}].mcp.auth.name` for api_key auth"
                            ),
                        });
                    };
                    let parsed_name =
                        HeaderName::from_bytes(raw_header_name.as_bytes()).map_err(|_| {
                            BranchBuildError::ConnectorInit {
                                branch_id: branch_id.clone(),
                                reason: "invalid api_key header name".to_owned(),
                            }
                        })?;
                    if FORBIDDEN_AUTH_HEADERS.contains(&parsed_name.as_str()) {
                        return Err(BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: format!(
                                "header `{}` cannot be overridden by api_key auth",
                                parsed_name.as_str()
                            ),
                        });
                    }
                    let secret = server_file.resolve_secret(secret_ref, &secret_field)?;
                    HeaderValue::from_str(secret.expose_secret()).map_err(|_| {
                        BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: "resolved api_key secret contains invalid HTTP header bytes"
                                .to_owned(),
                        }
                    })?;
                    mcp_cfg.redact.push(secret.expose_secret().to_owned());

                    // Enforce identical URL + loopback/cleartext-credentials policy as bearer tokens.
                    let _guard = ReqwestPost::new_with_egress_allow(
                        url,
                        Some(secret.clone()),
                        spec.allow_insecure,
                        &[],
                    )
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: err.to_string(),
                    })?;
                    let inner =
                        ReqwestPost::new_with_egress_allow(url, None, spec.allow_insecure, &[])
                            .map_err(|err| BranchBuildError::ConnectorInit {
                                branch_id: branch_id.clone(),
                                reason: err.to_string(),
                            })?;
                    let post = ApiKeyHttpPost {
                        inner,
                        header_name: parsed_name.as_str().to_owned(),
                        secret,
                    };
                    let transport = Arc::new(HttpTransport::new(post, mcp_cfg.max_frame_bytes));
                    let connector = McpConnector::new(transport, mcp_cfg)
                        .map_err(|err| BranchBuildError::ConnectorInit {
                            branch_id: branch_id.clone(),
                            reason: err.to_string(),
                        })?
                        .with_approval_verifying_key(approval_vk);
                    wrap_connector_with_redactor(
                        branch_id,
                        connector,
                        server_file.secret_redactor(),
                    )
                    .await
                }
            }
        }
        McpTransportKind::Stdio => {
            let Some(command) = spec.command.as_deref() else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `branches[{branch_index}].mcp.command`"),
                });
            };
            let Some(sha256) = spec.sha256.as_deref() else {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!("missing `branches[{branch_index}].mcp.sha256`"),
                });
            };
            let exec_path = PathBuf::from(command);
            let policy = match server_file.config().profile {
                Profile::Prod => LaunchPolicy::Refuse,
                Profile::Dev => LaunchPolicy::DevAllowList(vec![AllowedBinary {
                    path: exec_path.clone(),
                    sha256: sha256.to_owned(),
                    args: spec.args.clone(),
                    env: Vec::new(),
                }]),
            };
            let (stdio_transport, child) =
                spawn_stdio(&policy, &exec_path, mcp_cfg.max_frame_bytes).map_err(|err| {
                    BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: err.to_string(),
                    }
                })?;
            let connector = McpConnector::new(Arc::new(stdio_transport), mcp_cfg)
                .map_err(|err| BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: err.to_string(),
                })?
                .with_approval_verifying_key(approval_vk);
            let mut runtime =
                wrap_connector_with_redactor(branch_id, connector, server_file.secret_redactor())
                    .await?;
            runtime.handle = Box::new((runtime.handle, child));
            Ok(runtime)
        }
    }
}

/// Production [`BranchFactory`] constructing embedded connectors for all 12 configured
/// [`BranchProtocol`] variants over `ServerCore` and `in_memory_grpc` (`OPS-003`, `DATA-013`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultBranchFactory;

impl BranchFactory for DefaultBranchFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        branch_index: usize,
        branch: &'a BranchSpec,
        _uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        Box::pin(async move {
            let missing_table = |tbl: &str| BranchBuildError::ConnectorInit {
                branch_id: branch.id.clone(),
                reason: format!("missing `branches[{branch_index}].{tbl}` table"),
            };
            match branch.protocol {
                #[cfg(feature = "adapter-openapi")]
                BranchProtocol::Openapi => {
                    let spec = branch
                        .openapi
                        .as_ref()
                        .ok_or_else(|| missing_table("openapi"))?;
                    build_default_openapi_branch(server_file, branch_index, &branch.id, spec).await
                }
                #[cfg(not(feature = "adapter-openapi"))]
                BranchProtocol::Openapi => Err(BranchBuildError::ConnectorInit {
                    branch_id: branch.id.clone(),
                    reason: "branch protocol `openapi` requires `gap-server` feature `adapter-openapi` (`FED-014`)".to_owned(),
                }),
                BranchProtocol::Mcp => {
                    let spec = branch.mcp.as_ref().ok_or_else(|| missing_table("mcp"))?;
                    build_default_mcp_branch(server_file, branch_index, &branch.id, spec).await
                }
                BranchProtocol::Vector => {
                    let spec = branch
                        .vector
                        .as_ref()
                        .ok_or_else(|| missing_table("vector"))?;
                    crate::runtime_m8::build_default_vector_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Peer => {
                    let spec = branch.peer.as_ref().ok_or_else(|| missing_table("peer"))?;
                    crate::runtime_m8::build_default_peer_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Graphql => {
                    let spec = branch
                        .graphql
                        .as_ref()
                        .ok_or_else(|| missing_table("graphql"))?;
                    crate::runtime_m8::build_default_graphql_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        spec,
                    )
                    .await
                }
                BranchProtocol::Sql => {
                    let spec = branch.sql.as_ref().ok_or_else(|| missing_table("sql"))?;
                    crate::runtime_m8::build_default_sql_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        spec,
                    )
                    .await
                }
                BranchProtocol::Grpc => {
                    let spec = branch.grpc.as_ref().ok_or_else(|| missing_table("grpc"))?;
                    crate::runtime_m8::build_default_grpc_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Cli => {
                    let spec = branch.cli.as_ref().ok_or_else(|| missing_table("cli"))?;
                    crate::runtime_m8::build_default_cli_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Code => {
                    let spec = branch.code.as_ref().ok_or_else(|| missing_table("code"))?;
                    crate::runtime_m8::build_default_code_branch(server_file, &branch.id, spec)
                        .await
                }
                BranchProtocol::Ndc => {
                    let spec = branch.ndc.as_ref().ok_or_else(|| missing_table("ndc"))?;
                    crate::runtime_m8::build_default_ndc_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        spec,
                    )
                    .await
                }
                BranchProtocol::Olap => {
                    let spec = branch.olap.as_ref().ok_or_else(|| missing_table("olap"))?;
                    crate::runtime_m8::build_default_olap_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        spec,
                    )
                    .await
                }
                BranchProtocol::Surreal => {
                    let spec = branch
                        .surreal
                        .as_ref()
                        .ok_or_else(|| missing_table("surreal"))?;
                    crate::runtime_m8::build_default_surreal_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::A2a => {
                    let spec = branch.a2a.as_ref().ok_or_else(|| missing_table("a2a"))?;
                    crate::runtime_m8::build_default_a2a_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        spec,
                    )
                    .await
                }
                BranchProtocol::Browser => {
                    let spec = branch
                        .browser
                        .as_ref()
                        .ok_or_else(|| missing_table("browser"))?;
                    crate::runtime_m8::build_default_browser_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Computer => {
                    let spec = branch
                        .computer
                        .as_ref()
                        .ok_or_else(|| missing_table("computer"))?;
                    crate::runtime_m8::build_default_computer_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Lsp => {
                    let spec = branch.lsp.as_ref().ok_or_else(|| missing_table("lsp"))?;
                    crate::runtime_m8::build_default_lsp_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Docs => {
                    let spec = branch.docs.as_ref().ok_or_else(|| missing_table("docs"))?;
                    crate::runtime_m8::build_default_docs_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
                BranchProtocol::Media => {
                    let spec = branch.media.as_ref().ok_or_else(|| missing_table("media"))?;
                    crate::runtime_m8::build_default_media_branch(
                        server_file,
                        branch_index,
                        &branch.id,
                        branch.trust_tier(),
                        spec,
                    )
                    .await
                }
            }
        })
    }
}

/// Wraps any [`Connector`] in [`ServerCore`] + [`in_memory_grpc`] and executes the startup
/// `Describe` call using a fresh built-in [`gap_sec::vault::Redactor`].
///
/// Production branch builders SHOULD prefer [`wrap_connector_with_redactor`] with
/// [`ServerFile::secret_redactor`] so runtime vault secrets are scrubbed (`SEC-041`, `DATA-013`).
///
/// # Errors
///
/// Returns [`BranchBuildError::Describe`] naming `branch_id` if `Describe` fails or omits `description`.
pub async fn wrap_connector<C: Connector>(
    branch_id: &BranchId,
    connector: C,
) -> Result<BranchRuntime, BranchBuildError> {
    let default_redactor = gap_sec::vault::Redactor::new();
    wrap_connector_with_redactor(branch_id, connector, &default_redactor).await
}

fn describe_err_to_build_error(
    branch_id: &BranchId,
    redactor: &gap_sec::vault::Redactor,
    err: &NgcErrorInfo,
) -> BranchBuildError {
    let gap_code = err
        .details
        .as_ref()
        .and_then(|d| d.get("gap_code"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_reason = match gap_code {
        Some(code) if !err.message().contains(code) => {
            format!("[{code}] {}", err.message())
        }
        _ => err.message().to_owned(),
    };
    let reason = redactor.redact_error_message(&raw_reason);
    BranchBuildError::Describe {
        branch_id: branch_id.clone(),
        reason,
    }
}

/// Wraps any [`Connector`] in [`ServerCore`] + [`in_memory_grpc`] and executes the startup
/// `Describe` call, scrubbing failure messages with `redactor` (`SEC-041`, `ADR-034`, `DATA-013`).
///
/// # Errors
///
/// Returns [`BranchBuildError::Describe`] naming `branch_id` if `Describe` fails or omits `description`.
pub async fn wrap_connector_with_redactor<C: Connector>(
    branch_id: &BranchId,
    connector: C,
    redactor: &gap_sec::vault::Redactor,
) -> Result<BranchRuntime, BranchBuildError> {
    let core = Arc::new(ServerCore::new(connector, SdkServerConfig::default()));
    let (grpc_client, grpc_handle) = in_memory_grpc(core);
    let response = grpc_client
        .describe(DescribeRequest::default())
        .await
        .map_err(|err| describe_err_to_build_error(branch_id, redactor, &err))?;
    let description = response
        .description
        .ok_or_else(|| BranchBuildError::Describe {
            branch_id: branch_id.clone(),
            reason: "connector returned empty DescribeResponse".to_owned(),
        })?;
    let task_transport: Arc<dyn crate::runtime_m8::TaskStepTransport> =
        Arc::new(grpc_client.clone());
    Ok(BranchRuntime {
        client: Arc::new(grpc_client.clone()),
        task_client: Some(grpc_client),
        task_transport: Some(task_transport),
        description,
        handle: Box::new(grpc_handle),
    })
}

/// Wraps any [`Connector`] using [`wrap_in_process_connector_with_redactor`] and a default
/// pattern-based [`gap_sec::vault::Redactor`] (`FED-014`, `ADR-047`).
///
/// # Errors
///
/// Returns [`BranchBuildError::Describe`] naming `branch_id` if `Describe` fails or omits `description`.
pub async fn wrap_in_process_connector<C: Connector>(
    branch_id: &BranchId,
    connector: C,
) -> Result<BranchRuntime, BranchBuildError> {
    let default_redactor = gap_sec::vault::Redactor::new();
    wrap_in_process_connector_with_redactor(branch_id, connector, &default_redactor).await
}

/// Wraps any [`Connector`] in [`ServerCore`] + zero-spawn [`gap_exec::InProcess`] +
/// [`InProcessTaskTransport`](crate::runtime_m8::InProcessTaskTransport) without spawning an
/// `in_memory_grpc` server task, executing startup `Describe` directly in process (`FED-014`, `ADR-047`).
///
/// # Errors
///
/// Returns [`BranchBuildError::Describe`] naming `branch_id` if `Describe` fails or omits `description`.
pub async fn wrap_in_process_connector_with_redactor<C: Connector>(
    branch_id: &BranchId,
    connector: C,
    redactor: &gap_sec::vault::Redactor,
) -> Result<BranchRuntime, BranchBuildError> {
    let core = Arc::new(ServerCore::new(connector, SdkServerConfig::default()));
    let response = core
        .describe(
            DescribeRequest::default(),
            BTreeMap::new(),
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .map_err(|err| describe_err_to_build_error(branch_id, redactor, &err))?;
    let description = response
        .description
        .ok_or_else(|| BranchBuildError::Describe {
            branch_id: branch_id.clone(),
            reason: "connector returned empty DescribeResponse".to_owned(),
        })?;
    let client: Arc<dyn BranchClient> = Arc::new(gap_exec::InProcess::new(Arc::clone(&core)));
    let task_transport: Arc<dyn crate::runtime_m8::TaskStepTransport> = Arc::new(
        crate::runtime_m8::InProcessTaskTransport::new(Arc::clone(&core)),
    );
    Ok(BranchRuntime {
        client,
        task_client: None,
        task_transport: Some(task_transport),
        description,
        handle: Box::new(core),
    })
}

/// Startup failure during [`assemble`] (`Brief §3.2`, `INV-15`).
#[derive(Debug, Error)]
pub enum AssembleError {
    /// Configuration or local file validation error.
    #[error(transparent)]
    Config(#[from] ServerConfigError),
    /// Building or describing a branch failed.
    #[error(transparent)]
    Branch(#[from] BranchBuildError),
    /// Supergraph schema composition failed (`RUN-009`, `RUN-011`).
    #[error("supergraph composition failed (branch={branch}, code={code}): {message}")]
    Composition {
        /// Offending branch slug (`"<supergraph>"` when cross-branch).
        branch: String,
        /// Stable GAP [`ErrorCode`].
        code: ErrorCode,
        /// Human-readable diagnostic.
        message: String,
    },
    /// Publishing the initial snapshot failed.
    #[error(transparent)]
    SnapshotPublish(#[from] PublishError),
    /// Deriving [`gap_transport::TransportConfig`] failed validation.
    #[error(transparent)]
    Transport(#[from] ConfigValidationError),
    /// Constructing [`McpFacade`] failed validation.
    #[error(transparent)]
    Facade(#[from] FacadeConfigError),
    /// Constructing HTTP/3 TLS 1.3 server credentials failed (`OPS-005`, `INV-15`).
    #[error("HTTP/3 TLS configuration failed: {0}")]
    Http3Tls(String),
    /// Initializing multi-mode transport controller failed (`OPS-050`).
    #[error("multi-mode transport setup failed: {0}")]
    TransportMode(String),
    /// Dynamic snapshot publisher rejected an update (`FED-014`, `INV-01`).
    #[error("snapshot publisher rejected update: {0}")]
    Publisher(String),
}

struct DynamicBranchState {
    branch_inputs: Vec<BranchInput>,
    config: GapConfig,
    handles: BTreeMap<BranchId, BranchKeepAlive>,
}

/// Control-plane coordinator for wait-free hot-swappable branch registration (`FED-014`, `INV-01`, `INV-02`).
pub(crate) struct DynamicBranchManager {
    state: tokio::sync::Mutex<DynamicBranchState>,
    publisher: Arc<PublisherActor>,
    registry_handle: Arc<ConnectorRegistryHandle>,
    delegated_clients: Arc<crate::runtime_m8::ConnectorDelegatedStepClient>,
    secret_redactor: Arc<gap_sec::vault::Redactor>,
    batch_embedder: Option<Arc<dyn Embedder>>,
}

impl DynamicBranchManager {
    fn new(
        branch_inputs: Vec<BranchInput>,
        config: GapConfig,
        publisher: Arc<PublisherActor>,
        registry_handle: Arc<ConnectorRegistryHandle>,
        delegated_clients: Arc<crate::runtime_m8::ConnectorDelegatedStepClient>,
        secret_redactor: Arc<gap_sec::vault::Redactor>,
        batch_embedder: Option<Arc<dyn Embedder>>,
    ) -> Self {
        Self {
            state: tokio::sync::Mutex::new(DynamicBranchState {
                branch_inputs,
                config,
                handles: BTreeMap::new(),
            }),
            publisher,
            registry_handle,
            delegated_clients,
            secret_redactor,
            batch_embedder,
        }
    }

    pub(crate) async fn register_branch<C: Connector + 'static>(
        &self,
        branch_id: impl Into<String>,
        connector: C,
        trust: TrustTier,
    ) -> Result<u64, AssembleError> {
        let raw_id = branch_id.into();
        let bid = BranchId::new(&raw_id).map_err(|err| {
            ServerConfigError::Config(ConfigError::InvalidEntry {
                path: "branches[].id".to_owned(),
                reason: err.to_string(),
            })
        })?;
        let mut guard = self.state.lock().await;
        let runtime =
            wrap_in_process_connector_with_redactor(&bid, connector, &self.secret_redactor).await?;
        let uid = derive_branch_uid(&bid);
        let new_input = BranchInput {
            id: bid.clone(),
            uid,
            protocol: Protocol::Mcp,
            trust,
            endpoint: Endpoint {
                uri: format!("embedded://{bid}"),
                transport: "in-process".to_owned(),
            },
            description: runtime.description,
            status: BranchStatus::Active,
        };
        let mut next_inputs = guard.branch_inputs.clone();
        if let Some(existing) = next_inputs.iter_mut().find(|b| b.id == bid) {
            *existing = new_input;
        } else {
            next_inputs.push(new_input);
        }

        let cur_snap = self.publisher.pin();
        let fed_comp = compose_with_active_joins(&next_inputs, &cur_snap.joins).map_err(|err| {
            let code = err.code();
            let branch = err
                .branch_id
                .as_ref()
                .map_or_else(|| "<supergraph>".to_owned(), ToString::to_string);
            AssembleError::Composition {
                branch,
                code,
                message: err.error.to_string(),
            }
        })?;

        const FALLBACK_DEFAULT_MAX_IN_FLIGHT: u32 = 64;
        let max_in_flight = fed_comp
            .composition
            .branches
            .iter()
            .find(|b| b.uid == uid)
            .map_or(FALLBACK_DEFAULT_MAX_IN_FLIGHT, |b| b.limits.max_in_flight)
            .max(1);

        let (embedding_model_id, precomputed_vectors) =
            if let Some(ref batch_embedder) = self.batch_embedder {
                let precomputed = precompute_snapshot_embeddings(
                    &fed_comp.composition.branches,
                    batch_embedder.as_ref(),
                    guard.config.embeddings.batch_size,
                    &self.secret_redactor,
                )
                .await
                .map_err(EmbedWiringError::into_assemble_error)?;
                (precomputed.embedding_model_id, Some(precomputed.vectors))
            } else {
                (None, None)
            };

        let next_snapshot = crate::runtime_m8::build_indexed_snapshot_with_embeddings(
            &cur_snap,
            fed_comp.composition,
            fed_comp.joins,
            &next_inputs,
            &guard.config,
            embedding_model_id,
            precomputed_vectors,
        );

        let prev_registry = self.registry_handle.current();
        let next_registry =
            Arc::new(prev_registry.with_branch_upserted(uid, runtime.client, max_in_flight));
        let prev_transport = self.delegated_clients.get(bid.as_str());

        // Swap execution registry BEFORE publishing snapshot so new snapshot requests never miss `uid`.
        let _ = self.registry_handle.swap(next_registry);
        if let Some(ref tt) = runtime.task_transport {
            self.delegated_clients.upsert(bid.as_str(), Arc::clone(tt));
        }

        let publish_res =
            self.publisher
                .publish(next_snapshot, &PublishOptions::default(), Vec::new());
        match publish_res {
            Ok(record) => {
                guard.branch_inputs = next_inputs;
                guard.handles.insert(bid, runtime.handle);
                Ok(record.generation)
            }
            Err(err) => {
                let _ = self.registry_handle.swap(prev_registry);
                match prev_transport {
                    Some(old) => self.delegated_clients.upsert(bid.as_str(), old),
                    None => {
                        let _ = self.delegated_clients.remove(bid.as_str());
                    }
                }
                Err(AssembleError::Publisher(err.to_string()))
            }
        }
    }

    pub(crate) async fn unregister_branch(&self, branch_id: &str) -> Result<u64, AssembleError> {
        let bid = BranchId::new(branch_id).map_err(|err| {
            ServerConfigError::Config(ConfigError::InvalidEntry {
                path: "branches[].id".to_owned(),
                reason: err.to_string(),
            })
        })?;
        let mut guard = self.state.lock().await;
        let Some(pos) = guard.branch_inputs.iter().position(|b| b.id == bid) else {
            return Err(AssembleError::Composition {
                branch: branch_id.to_owned(),
                code: ErrorCode::ValidationError,
                message: format!("branch `{branch_id}` is not registered"),
            });
        };
        let mut next_inputs = guard.branch_inputs.clone();
        let removed = next_inputs.remove(pos);

        let cur_snap = self.publisher.pin();
        let fed_comp = compose_with_active_joins(&next_inputs, &cur_snap.joins).map_err(|err| {
            let code = err.code();
            let branch = err
                .branch_id
                .as_ref()
                .map_or_else(|| "<supergraph>".to_owned(), ToString::to_string);
            AssembleError::Composition {
                branch,
                code,
                message: err.error.to_string(),
            }
        })?;

        let (embedding_model_id, precomputed_vectors) =
            if let Some(ref batch_embedder) = self.batch_embedder {
                let precomputed = precompute_snapshot_embeddings(
                    &fed_comp.composition.branches,
                    batch_embedder.as_ref(),
                    guard.config.embeddings.batch_size,
                    &self.secret_redactor,
                )
                .await
                .map_err(EmbedWiringError::into_assemble_error)?;
                (precomputed.embedding_model_id, Some(precomputed.vectors))
            } else {
                (None, None)
            };

        let next_snapshot = crate::runtime_m8::build_indexed_snapshot_with_embeddings(
            &cur_snap,
            fed_comp.composition,
            fed_comp.joins,
            &next_inputs,
            &guard.config,
            embedding_model_id,
            precomputed_vectors,
        );

        // Publish snapshot FIRST so in-flight requests pinning `cur_snap` finish against the live client (`INV-01`).
        let record = self
            .publisher
            .publish(next_snapshot, &PublishOptions::default(), Vec::new())
            .map_err(|err| AssembleError::Publisher(err.to_string()))?;

        let cur_reg = self.registry_handle.current();
        let _ = self
            .registry_handle
            .swap(Arc::new(cur_reg.without_branch(&removed.uid)));
        let _ = self.delegated_clients.remove(bid.as_str());
        guard.handles.remove(&bid);
        guard.branch_inputs = next_inputs;
        Ok(record.generation)
    }
}

/// Fully wired, ready-to-serve gateway runtime (`Brief §3.2`).
pub struct Assembled {
    /// Shared transport state with `McpFacade` mounted under `/mcp`.
    pub app_state: Arc<AppState>,
    /// Wait-free `ArcSwap` handle pinned per request (`INV-01`).
    pub snapshot_handle: Arc<SnapshotHandle>,
    /// Wait-free `ArcSwap` handle for hot-swapping branch clients (`FED-014`, `INV-02`).
    pub registry_handle: Arc<ConnectorRegistryHandle>,
    /// Serialized snapshot publisher coordinating monotonic generations (`INV-01`, `FED-014`).
    pub publisher: Arc<PublisherActor>,
    /// Hot-swappable delegated task step client map (`FED-014`, `CMP-024`).
    pub delegated_clients: Arc<crate::runtime_m8::ConnectorDelegatedStepClient>,
    /// Non-generative System-1 decision evaluation service (`GQL-025`, `INV-17`).
    pub decision_service: Arc<dyn DecisionEvaluationService>,
    /// Inbound MCP `2026-07-28` / `2025-11-25` facade.
    pub facade: McpFacade,
    /// Wired discovery service and optional System-1 router handle (`RTE-044`, `INV-17`).
    pub discovery: WiredS1Discovery,
    /// In-process `GraphqlEngine` executing `Operation -> Authz -> Plan -> Exec`.
    pub engine: TransportEngine,
    /// Shared atomic drain flag toggled on first shutdown signal (`RUN-090`).
    pub draining: Arc<AtomicBool>,
    /// Validated `GapConfig` used to assemble this runtime.
    pub config: GapConfig,
    /// Non-fatal composition warnings recorded at startup.
    pub warnings: Vec<CompositionWarning>,
    /// Shared response cache wired into HTTP, local IPC, offline LAN, and in-process transport (`RUN-097`).
    pub response_cache: Arc<ResponseCache>,
    /// Warm-start / serverless persistent snapshot metadata cache (`OPS-054`).
    pub snapshot_cache: Arc<SnapshotCache>,
    /// Outcome recorded by [`SnapshotCache`] bootstrap during gateway assembly (`OPS-054`).
    pub snapshot_cache_outcome: SnapshotCacheBootstrapStatus,
    pub(crate) state_dir: PathBuf,
    pub(crate) tenant_salt: [u8; 32],
    pub(crate) lan_tls_pem: Option<(SecretString, SecretString)>,
    pub(crate) dynamic_manager: Arc<DynamicBranchManager>,
    #[allow(dead_code)]
    branch_handles: Vec<BranchKeepAlive>,
    #[cfg(feature = "http3")]
    http3_tls: Option<Http3TlsConfig>,
    #[cfg(feature = "http3")]
    http3_dev_cert_der: Option<Vec<u8>>,
    tcp_tls: Option<TcpTlsConfig>,
}

/// Startup outcome of [`SnapshotCache`] warm-load or live composition fallback (`OPS-054`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCacheBootstrapStatus {
    /// Directory containing `<tenant>/<key>.json` cached snapshot entries.
    pub cache_root: PathBuf,
    /// Exact entry path for the assembled tenant/branch-set/embedding key.
    pub entry_path: PathBuf,
    /// Key derived from `(tenant_id, SNAPSHOT_FORMAT_VERSION, branch_set_hash, embedding_model_id)`.
    pub cache_key: SnapshotCacheKey,
    /// `true` if startup loaded and verified an existing cache entry without live fallback.
    pub from_cache: bool,
    /// Recorded miss/fallback reason when `from_cache == false`.
    pub miss_reason: Option<SnapshotCacheMiss>,
}

struct SnapshotCacheKeyedMacHook {
    key: [u8; 32],
}

impl SnapshotCacheKeyedMacHook {
    const ALGORITHM: &'static str = "blake3-keyed-256";
    const KEY_ID: &'static str = "tenant-salt-v1";

    fn from_tenant_salt(tenant_salt: [u8; 32]) -> Self {
        Self {
            key: blake3::derive_key("gap.snapshot_cache.sig.v1", &tenant_salt),
        }
    }
}

impl fmt::Debug for SnapshotCacheKeyedMacHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotCacheKeyedMacHook")
            .field("algorithm", &Self::ALGORITHM)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SnapshotCacheSigner for SnapshotCacheKeyedMacHook {
    fn sign(&self, payload: &[u8]) -> Result<SnapshotCacheSignature, SnapshotCacheError> {
        let tag = blake3::keyed_hash(&self.key, payload);
        Ok(SnapshotCacheSignature {
            algorithm: Self::ALGORITHM.to_owned(),
            key_id: Some(Self::KEY_ID.to_owned()),
            bytes: tag.as_bytes().to_vec(),
        })
    }
}

impl SnapshotCacheVerifier for SnapshotCacheKeyedMacHook {
    fn verify(
        &self,
        payload: &[u8],
        signature: &SnapshotCacheSignature,
    ) -> Result<(), SnapshotCacheError> {
        if signature.algorithm != Self::ALGORITHM
            || signature.key_id.as_deref() != Some(Self::KEY_ID)
        {
            return Err(SnapshotCacheError::Miss(
                SnapshotCacheMiss::InvalidSignature {
                    reason: "unexpected snapshot cache signature algorithm or key_id".to_owned(),
                },
            ));
        }
        let expected = blake3::keyed_hash(&self.key, payload);
        if !gap_sec::crypto::ct_eq(expected.as_bytes(), &signature.bytes) {
            return Err(SnapshotCacheError::Miss(
                SnapshotCacheMiss::InvalidSignature {
                    reason: "snapshot cache keyed MAC mismatch".to_owned(),
                },
            ));
        }
        Ok(())
    }
}

fn bootstrap_snapshot_cache(
    state_dir: &Path,
    profile: Profile,
    live_snapshot: &Snapshot,
    tenant_salt: [u8; 32],
) -> (Arc<SnapshotCache>, SnapshotCacheBootstrapStatus) {
    let cache_root = state_dir.join("snapshot_cache");
    let cache_cfg = SnapshotCacheConfig::for_profile(&cache_root, profile);
    let mut cache = SnapshotCache::with_config(cache_cfg);
    if profile == Profile::Prod {
        let hook = Arc::new(SnapshotCacheKeyedMacHook::from_tenant_salt(tenant_salt));
        cache = cache
            .with_signer(Arc::clone(&hook) as Arc<dyn SnapshotCacheSigner>)
            .with_verifier(hook as Arc<dyn SnapshotCacheVerifier>);
    }
    let snapshot_cache = Arc::new(cache);

    let live_meta = CachedSnapshotMetadata::from_snapshot(live_snapshot);
    let cache_key = live_meta.cache_key();
    let entry_path = snapshot_cache.entry_path(&cache_key);

    let Ok(res) = snapshot_cache.load_or_populate(&cache_key, |miss| {
        tracing::debug!(
            reason = %miss,
            path = %entry_path.display(),
            "snapshot cache miss; falling back to live snapshot composition"
        );
        Ok::<_, std::convert::Infallible>(live_meta.clone())
    });
    let status = SnapshotCacheBootstrapStatus {
        cache_root,
        entry_path,
        cache_key,
        from_cache: res.from_cache,
        miss_reason: res.miss_reason,
    };

    (snapshot_cache, status)
}

impl Assembled {
    /// Resolved TLS 1.3 QUIC configuration when `[server].http3_listen` or TLS secrets are set (`OPS-005`).
    #[cfg(feature = "http3")]
    #[must_use]
    pub const fn http3_tls(&self) -> Option<&Http3TlsConfig> {
        self.http3_tls.as_ref()
    }

    /// Resolved TCP TLS/mTLS configuration when TCP TLS or mandatory federation mTLS is enabled (`FED-008`, `SEC-001`).
    #[must_use]
    pub const fn tcp_tls(&self) -> Option<&TcpTlsConfig> {
        self.tcp_tls.as_ref()
    }

    /// Ephemeral self-signed DER certificate generated only in `profile = "dev"` when explicit TLS
    /// secrets were omitted (`OPS-005`).
    #[must_use]
    #[cfg(feature = "http3")]
    pub fn http3_dev_cert_der(&self) -> Option<&[u8]> {
        self.http3_dev_cert_der.as_deref()
    }
}

impl fmt::Debug for Assembled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Assembled")
            .field("app_state", &self.app_state)
            .field("generation", &self.snapshot_handle.generation())
            .field("router_id", &self.discovery.router_id())
            .field("draining", &self.draining)
            .field("warnings", &self.warnings.len())
            .finish_non_exhaustive()
    }
}

fn branch_protocol_and_endpoint(branch: &BranchSpec) -> (Protocol, Endpoint) {
    let (snap_proto, custom_name) = branch.protocol.snapshot_protocol();
    match branch.protocol {
        BranchProtocol::Openapi => {
            let uri = branch
                .openapi
                .as_ref()
                .map_or_else(String::new, |s| s.base_url.clone());
            (
                snap_proto,
                Endpoint {
                    uri,
                    transport: "http".to_owned(),
                },
            )
        }
        BranchProtocol::Mcp => match branch.mcp.as_ref() {
            Some(mcp) if mcp.transport == McpTransportKind::Stdio => (
                snap_proto,
                Endpoint {
                    uri: mcp.command.clone().unwrap_or_default(),
                    transport: "stdio".to_owned(),
                },
            ),
            Some(mcp) => (
                snap_proto,
                Endpoint {
                    uri: mcp.url.clone().unwrap_or_default(),
                    transport: "http".to_owned(),
                },
            ),
            None => (
                snap_proto,
                Endpoint {
                    uri: String::new(),
                    transport: "http".to_owned(),
                },
            ),
        },
        BranchProtocol::Vector => (
            snap_proto,
            Endpoint {
                uri: branch
                    .vector
                    .as_ref()
                    .map_or_else(String::new, |v| v.endpoint.clone()),
                transport: custom_name.unwrap_or("vector").to_owned(),
            },
        ),
        BranchProtocol::Peer => (
            snap_proto,
            Endpoint {
                uri: branch
                    .peer
                    .as_ref()
                    .map_or_else(String::new, |p| p.endpoint.clone()),
                transport: branch.peer.as_ref().map_or_else(
                    || "grpc".to_owned(),
                    |p| format!("{:?}", p.transport).to_ascii_lowercase(),
                ),
            },
        ),
        BranchProtocol::Graphql => (
            snap_proto,
            Endpoint {
                uri: branch
                    .graphql
                    .as_ref()
                    .map_or_else(String::new, |g| g.endpoint.clone()),
                transport: "http".to_owned(),
            },
        ),
        BranchProtocol::Sql => (
            snap_proto,
            Endpoint {
                uri: branch
                    .sql
                    .as_ref()
                    .map_or_else(String::new, |s| s.dsn.clone()),
                transport: branch.sql.as_ref().map_or_else(
                    || "sqlite".to_owned(),
                    |s| format!("{:?}", s.dialect).to_ascii_lowercase(),
                ),
            },
        ),
        BranchProtocol::Grpc => (
            snap_proto,
            Endpoint {
                uri: branch
                    .grpc
                    .as_ref()
                    .map_or_else(String::new, |g| g.endpoint.clone()),
                transport: "grpc".to_owned(),
            },
        ),
        BranchProtocol::Cli => (
            snap_proto,
            Endpoint {
                uri: branch
                    .cli
                    .as_ref()
                    .map_or_else(String::new, |c| c.command.clone()),
                transport: "stdio".to_owned(),
            },
        ),
        BranchProtocol::Code => (
            snap_proto,
            Endpoint {
                uri: branch
                    .code
                    .as_ref()
                    .map_or_else(String::new, |c| c.root_dir.clone()),
                transport: "local".to_owned(),
            },
        ),
        BranchProtocol::Ndc => (
            snap_proto,
            Endpoint {
                uri: branch
                    .ndc
                    .as_ref()
                    .map_or_else(String::new, |n| n.endpoint.clone()),
                transport: custom_name.unwrap_or("ndc").to_owned(),
            },
        ),
        BranchProtocol::Olap => (
            snap_proto,
            Endpoint {
                uri: branch
                    .olap
                    .as_ref()
                    .map_or_else(String::new, |o| o.endpoint.clone()),
                transport: custom_name.unwrap_or("olap").to_owned(),
            },
        ),
        BranchProtocol::Surreal => (
            snap_proto,
            Endpoint {
                uri: branch
                    .surreal
                    .as_ref()
                    .map_or_else(String::new, |s| s.endpoint.clone()),
                transport: custom_name.unwrap_or("surreal").to_owned(),
            },
        ),
        BranchProtocol::A2a => (
            snap_proto,
            Endpoint {
                uri: branch
                    .a2a
                    .as_ref()
                    .map_or_else(String::new, |s| s.url.clone()),
                transport: "http".to_owned(),
            },
        ),
        BranchProtocol::Browser => (
            snap_proto,
            Endpoint {
                uri: branch
                    .browser
                    .as_ref()
                    .map_or_else(String::new, |b| b.cdp_endpoint.clone()),
                transport: custom_name.unwrap_or("browser").to_owned(),
            },
        ),
        BranchProtocol::Computer => (
            snap_proto,
            Endpoint {
                uri: branch
                    .computer
                    .as_ref()
                    .and_then(|c| c.sandbox_endpoint.clone())
                    .unwrap_or_default(),
                transport: custom_name.unwrap_or("computer").to_owned(),
            },
        ),
        BranchProtocol::Lsp => (
            snap_proto,
            Endpoint {
                uri: branch
                    .lsp
                    .as_ref()
                    .map_or_else(String::new, |l| l.root_dir.clone()),
                transport: custom_name.unwrap_or("lsp").to_owned(),
            },
        ),
        BranchProtocol::Docs => (
            snap_proto,
            Endpoint {
                uri: branch
                    .docs
                    .as_ref()
                    .map_or_else(String::new, |d| d.root_dir.clone()),
                transport: custom_name.unwrap_or("docs").to_owned(),
            },
        ),
        BranchProtocol::Media => (
            snap_proto,
            Endpoint {
                uri: branch
                    .media
                    .as_ref()
                    .map_or_else(String::new, |m| m.workspace_dir.clone()),
                transport: custom_name.unwrap_or("media").to_owned(),
            },
        ),
    }
}

/// Assembles [`Assembled`] from `server_file` using `factory` (`Brief §3.2`).
///
/// # Errors
///
/// Returns [`AssembleError`] if any branch fails to build/describe, supergraph composition fails, or
/// transport/facade validation fails.
pub async fn assemble(
    server_file: &ServerFile,
    factory: &dyn BranchFactory,
) -> Result<Assembled, AssembleError> {
    assemble_with_persisted_store(server_file, factory, Arc::new(gap_ql::EmptyPersistedStore)).await
}

/// Assembles [`Assembled`] from `server_file` using `factory` and an explicit
/// [`gap_ql::PersistedOperationStore`] (`Brief §3.2`, `GQL-061`).
///
/// # Errors
///
/// Returns [`AssembleError`] if any branch fails to build/describe, supergraph composition fails, or
/// transport/facade validation fails.
pub async fn assemble_with_persisted_store(
    server_file: &ServerFile,
    factory: &dyn BranchFactory,
    persisted_store: Arc<dyn gap_ql::PersistedOperationStore>,
) -> Result<Assembled, AssembleError> {
    let configured_embedders =
        build_configured_embedders(server_file).map_err(EmbedWiringError::into_assemble_error)?;
    assemble_with_embedders_and_persisted_store(
        server_file,
        factory,
        persisted_store,
        configured_embedders,
    )
    .await
}

/// Internal assembly overrides used by [`crate::embed::EmbeddedGatewayBuilder`] (`FED-013`).
#[derive(Default)]
pub(crate) struct AssembleExtras {
    pub(crate) a2a_backend_override: Option<Arc<dyn gap_a2a::inbound::A2aTaskBackend>>,
    pub(crate) a2a_text_agent: Option<Arc<dyn crate::runtime_m8::A2aTextAgentHandler>>,
    pub(crate) a2a_base_url: Option<String>,
    pub(crate) a2a_fleet_provider_override: Option<Arc<dyn gap_a2a::inbound::FleetRuntimeProvider>>,
    pub(crate) s1_mode_override: Option<crate::wiring_s1::S1BackendMode>,
    pub(crate) decision_service_override:
        Option<Arc<dyn gap_core::decision::DecisionEvaluationService>>,
    pub(crate) policy_store_override: Option<Arc<gap_sec::authz::PolicyStore>>,
}

/// Assembles [`Assembled`] from `server_file` using `factory`, an explicit
/// [`gap_ql::PersistedOperationStore`], and pre-built [`ConfiguredEmbedders`]
/// (`RTE-007`..`RTE-009`, `ING-039`, `GQL-061`).
///
/// # Errors
///
/// Returns [`AssembleError`] if any branch fails to build/describe, supergraph composition fails,
/// outbound embedding security policy blocks startup indexing, or transport/facade validation fails.
pub async fn assemble_with_embedders_and_persisted_store(
    server_file: &ServerFile,
    factory: &dyn BranchFactory,
    persisted_store: Arc<dyn gap_ql::PersistedOperationStore>,
    configured_embedders: ConfiguredEmbedders,
) -> Result<Assembled, AssembleError> {
    Box::pin(assemble_with_embedders_persisted_store_and_extras(
        server_file,
        factory,
        persisted_store,
        configured_embedders,
        AssembleExtras::default(),
    ))
    .await
}

pub(crate) async fn assemble_with_embedders_persisted_store_and_extras(
    server_file: &ServerFile,
    factory: &dyn BranchFactory,
    persisted_store: Arc<dyn gap_ql::PersistedOperationStore>,
    configured_embedders: ConfiguredEmbedders,
    extras: AssembleExtras,
) -> Result<Assembled, AssembleError> {
    let cfg = server_file.config();
    let mut branch_inputs = Vec::with_capacity(cfg.branches.len());
    let mut built_clients: Vec<(BranchUid, Arc<dyn BranchClient>)> =
        Vec::with_capacity(cfg.branches.len());
    let mut task_transports: BTreeMap<String, Arc<dyn crate::runtime_m8::TaskStepTransport>> =
        BTreeMap::new();
    let mut branch_handles = Vec::with_capacity(cfg.branches.len());

    for (idx, branch) in cfg.branches.iter().enumerate() {
        let uid = branch.uid.unwrap_or_else(|| derive_branch_uid(&branch.id));
        let runtime = factory.build_branch(server_file, idx, branch, uid).await?;
        let (protocol, endpoint) = branch_protocol_and_endpoint(branch);
        branch_inputs.push(BranchInput {
            id: branch.id.clone(),
            uid,
            protocol,
            trust: branch.trust_tier(),
            endpoint,
            description: runtime.description,
            status: BranchStatus::Active,
        });
        if let Some(tt) = runtime.task_transport {
            task_transports.insert(branch.id.to_string(), tt);
        } else if let Some(tc) = runtime.task_client {
            task_transports.insert(branch.id.to_string(), Arc::new(tc));
        }
        built_clients.push((uid, runtime.client));
        branch_handles.push(runtime.handle);
    }

    let fed_comp =
        compose_with_active_joins(&branch_inputs, &JoinGraph::empty()).map_err(|err| {
            let code = err.code();
            let branch = err
                .branch_id
                .as_ref()
                .map_or_else(|| "<supergraph>".to_owned(), ToString::to_string);
            AssembleError::Composition {
                branch,
                code,
                message: err.error.to_string(),
            }
        })?;
    let warnings = fed_comp.composition.warnings.clone();

    let desc_by_uid: BTreeMap<BranchUid, &Arc<BranchDescriptor>> = fed_comp
        .composition
        .branches
        .iter()
        .map(|d| (d.uid, d))
        .collect();
    const FALLBACK_DEFAULT_MAX_IN_FLIGHT: u32 = 64;
    let mut registry_builder = ConnectorRegistry::builder()
        .with_secret_redactor(Arc::clone(server_file.secret_redactor()));
    for (uid, client) in built_clients {
        let max_in_flight = desc_by_uid
            .get(&uid)
            .map_or(FALLBACK_DEFAULT_MAX_IN_FLIGHT, |d| d.limits.max_in_flight)
            .max(1);
        registry_builder = registry_builder.register(uid, client, max_in_flight);
    }
    let registry = Arc::new(registry_builder.build());
    let registry_handle = Arc::new(ConnectorRegistryHandle::new(Arc::clone(&registry)));

    let batch_embedder_for_dynamic = configured_embedders.batch.clone();
    let (embedding_model_id, precomputed_vectors) =
        if let Some(ref batch_embedder) = configured_embedders.batch {
            let precomputed = precompute_snapshot_embeddings(
                &fed_comp.composition.branches,
                batch_embedder.as_ref(),
                cfg.embeddings.batch_size,
                server_file.secret_redactor(),
            )
            .await
            .map_err(EmbedWiringError::into_assemble_error)?;
            (precomputed.embedding_model_id, Some(precomputed.vectors))
        } else {
            (None, None)
        };

    let base_snapshot = Snapshot::empty_for_tenant(0, cfg.gateway.default_tenant.clone());
    let initial_snapshot = crate::runtime_m8::build_indexed_snapshot_with_embeddings(
        &base_snapshot,
        fed_comp.composition,
        fed_comp.joins,
        &branch_inputs,
        cfg,
        embedding_model_id,
        precomputed_vectors,
    );
    let m8_bundle = crate::runtime_m8::init_m8_runtime_bundle_with_dynamic(
        server_file,
        initial_snapshot,
        Arc::clone(&registry_handle),
        &branch_inputs,
        &fed_comp.pending_joins,
        task_transports,
        extras.policy_store_override,
    )?;
    let snapshot_handle = m8_bundle.publisher.handle();
    crate::runtime_m8::verify_proposed_peer_joins_at_startup_with_config(
        Some(server_file),
        &snapshot_handle.pin(),
        &registry,
        &m8_bundle.proposal_service,
        &branch_inputs,
        &fed_comp.pending_joins,
        m8_bundle.tenant_salt,
        cfg.profile,
    )
    .await;

    let state_dir = crate::runtime_m8::resolve_state_dir(server_file);
    let (snapshot_cache, snapshot_cache_outcome) = bootstrap_snapshot_cache(
        &state_dir,
        cfg.profile,
        &snapshot_handle.pin(),
        m8_bundle.tenant_salt,
    );

    let draining = Arc::new(AtomicBool::new(false));
    let plan_cache = Arc::new(PlanCache::new(PlanCacheConfig::default()));
    let metrics = Arc::new(TransportMetrics::new());

    let default_deadline = Duration::from_millis(cfg.limits.request_deadline_ms);
    let max_deadline = DEFAULT_MAX_DEADLINE
        .max(default_deadline)
        .min(HARD_MAX_DEADLINE);

    let mut api_keys = Vec::with_capacity(cfg.api_keys.len());
    for key in &cfg.api_keys {
        api_keys.push(ApiKeyRecord::try_new(
            &key.id,
            &key.key_hash,
            key.tenant.clone(),
            key.scopes.iter().cloned().collect(),
        )?);
    }

    let exec_limits = ExecLimits {
        max_response_bytes: usize::try_from(cfg.limits.max_response_body_bytes)
            .unwrap_or(usize::MAX),
        ..ExecLimits::default()
    };

    let mut transport_config = TransportConfig::for_profile(cfg.profile);
    transport_config.limits = cfg.limits.clone();
    transport_config.default_deadline = default_deadline;
    transport_config.max_deadline = max_deadline;
    transport_config.exec = exec_limits;
    transport_config.api_keys = api_keys;
    transport_config.draining = Arc::clone(&draining);
    // `[auth].allow_anonymous` decides whether a credential-less request is served (`SEC-002`); `prod` never allows it.
    transport_config.allow_anonymous = cfg.auth.allow_anonymous && cfg.profile == Profile::Dev;
    transport_config.default_tenant = cfg.gateway.default_tenant.clone();
    transport_config.operation_mode = cfg.gateway.operation_mode;
    transport_config.graphql_field_suggestions = cfg.gateway.graphql_field_suggestions;
    transport_config.graphql_disable_introspection = cfg.gateway.graphql_disable_introspection;
    transport_config.local_ipc = cfg.transport_modes.local_ipc.clone();
    transport_config.fast_path = cfg.gateway.fast_path.clone();

    let default_cache_cfg = TransportResponseCacheConfig::default();
    let max_weight_bytes = default_cache_cfg
        .max_weight_bytes
        .max(u64::try_from(cfg.gateway.response_cache.max_entry_bytes).unwrap_or(u64::MAX));
    let response_cache = Arc::new(ResponseCache::new(TransportResponseCacheConfig {
        enabled: cfg.gateway.response_cache.enabled,
        max_entries: cfg.gateway.response_cache.max_entries,
        max_entry_bytes: cfg.gateway.response_cache.max_entry_bytes,
        max_weight_bytes,
        ttl: Duration::from_secs(cfg.gateway.response_cache.ttl_secs),
    }));

    let rate_cfg = gap_transport::ratelimit::RateLimitConfig {
        cluster_replicas: cfg.limits.cluster_quota.cluster_replicas.max(1),
        ..gap_transport::ratelimit::RateLimitConfig::default()
    };
    let limiter_cfg = gap_transport::shed::LimiterConfig::default();
    let admission: Arc<dyn gap_transport::AdmissionPolicy> = Arc::new(
        gap_transport::GatewayAdmission::new(
            limiter_cfg,
            rate_cfg,
            Arc::new(gap_core::clock::SystemClock),
        )
        .map_err(|err| {
            AssembleError::Config(ServerConfigError::Config(ConfigError::InvalidEntry {
                path: "limits".to_owned(),
                reason: err.to_string(),
            }))
        })?,
    );

    let hardware_profile = Arc::new(gap_core::hw_profile::HardwareProfile::detect());
    let engine_config = cfg.engine.clone();
    tracing::info!(
        simd_tier = ?hardware_profile.simd_tier,
        cache_line_bytes = hardware_profile.cache_line_bytes,
        recommended_hot_shards = hardware_profile.recommended_hot_shards,
        recommended_bg_threads = hardware_profile.recommended_bg_threads,
        bloom_semi_join = engine_config.bloom_semi_join,
        idempotency_shield = engine_config.idempotency_shield,
        quantized_vector_mode = ?engine_config.quantized_vector_mode,
        redactor_automaton = engine_config.redactor_automaton,
        cedar_bitset_eval = engine_config.cedar_bitset_eval,
        slot_pool_ring = engine_config.slot_pool_ring,
        "adaptive engine profile initialized (OPT-006, OPT-007)"
    );

    let secret_redactor = Arc::clone(server_file.secret_redactor());
    let attach_m8 = |mut state: AppState| -> AppState {
        if let Some(ref ps) = m8_bundle.policy_store {
            state = state.with_policy_store(Arc::clone(ps));
        }
        if let Some(ref dl) = m8_bundle.decision_logger {
            state = state.with_decision_logger(Arc::clone(dl));
        }
        state
            .with_hardware_profile(Arc::clone(&hardware_profile))
            .with_engine_config(engine_config.clone())
            .with_persisted_store(Arc::clone(&persisted_store))
            .with_admission_policy(Arc::clone(&admission))
            .with_secret_redactor(Arc::clone(&secret_redactor))
            .with_response_cache(Arc::clone(&response_cache))
            .with_session_risk(Arc::clone(&m8_bundle.session_risk))
            .with_pipeline_deps(m8_bundle.pipeline_deps.clone())
            .with_receipt_config(m8_bundle.receipt_config.clone())
            .with_audit_sequencer(Arc::clone(&m8_bundle.audit_sequencer))
            .with_builtin_dispatcher(Arc::clone(&m8_bundle.builtin_dispatcher)
                as Arc<dyn gap_transport::BuiltinDispatcherHook>)
    };

    let engine_state = Arc::new(
        attach_m8(AppState::try_new(
            Arc::clone(&snapshot_handle),
            Arc::clone(&registry),
            Arc::clone(&plan_cache),
            transport_config.clone(),
            Arc::clone(&metrics),
        )?)
        .with_registry_handle(Arc::clone(&registry_handle)),
    );
    let engine = TransportEngine::new(engine_state);
    let _ = m8_bundle.engine_slot.set(Arc::new(engine.clone()));

    let visibility: Arc<dyn Visibility> = match cfg.profile {
        Profile::Prod => Arc::new(HideT2),
        Profile::Dev => Arc::new(AllVisible),
    };
    let max_request_bytes = usize::try_from(cfg.limits.max_request_body_bytes)
        .unwrap_or(DEFAULT_MAX_REQUEST_BYTES)
        .min(HARD_MAX_REQUEST_BYTES);
    let facade_cfg = FacadeConfig {
        spotlight: cfg.gateway.facade_spotlight,
        max_request_bytes,
        server_name: "gap-server".to_owned(),
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
        ..FacadeConfig::default()
    };
    let facade = McpFacade::builder(Arc::new(engine.clone()))
        .visibility(visibility)
        .config(facade_cfg)
        .limits(cfg.limits.clone())
        .redactor(Arc::clone(&secret_redactor))
        .tasks(Arc::clone(&m8_bundle.builtin_dispatcher) as Arc<dyn gap_mcp::inbound::TaskBackend>)
        .build()?;

    let mut s1_cfg = S1WiringConfig::from_server_file_with_embedder(
        server_file,
        configured_embedders.discovery,
    )?;
    if let Some(mode) = extras.s1_mode_override {
        s1_cfg.mode = mode;
    }
    let discovery = wire_s1_discovery(&s1_cfg);
    let decision_service = extras
        .decision_service_override
        .unwrap_or_else(|| Arc::clone(&discovery.decision_service));
    m8_bundle
        .builtin_dispatcher
        .set_decision_service(Arc::clone(&decision_service));
    if let Some(ref warn_msg) = discovery.degraded_startup_warning {
        tracing::warn!(
            warning = %warn_msg,
            "System-1 discovery degraded at startup; serving baseline (`INV-17`)"
        );
    }

    let profile_for_vis = cfg.profile;
    let policy_for_vis = m8_bundle.policy_store.clone();
    type BranchVisibilityFn =
        dyn Fn(&gap_core::context::RequestContext, &BranchDescriptor) -> bool + Send + Sync;
    let branch_visibility: Arc<BranchVisibilityFn> = Arc::new(move |ctx, bd| {
        if profile_for_vis == Profile::Prod && bd.trust == TrustTier::T2 {
            return false;
        }
        if let Some(ref ps) = policy_for_vis {
            let policy = ps.pin();
            let authz_ctx = gap_sec::authz::AuthzContext::minimal(ctx.principal.tenant.clone());
            let mut res = gap_sec::authz::ResourceAttributes::operation(
                bd.id.as_str(),
                ctx.principal.tenant.clone(),
                bd.id.as_str(),
                bd.trust,
                gap_core::snapshot::SideEffectLevel::None,
            );
            res.kind = gap_sec::authz::ResourceKind::Branch;
            res.status = bd.status;
            return policy
                .evaluate_principal(
                    &ctx.principal,
                    gap_sec::authz::AuthzAction::Discover,
                    &res,
                    &authz_ctx,
                )
                .decision
                == gap_sec::authz::DecisionKind::Allow;
        }
        true
    });

    let agui_cfg = AgUiConfig {
        spotlight: cfg.gateway.facade_spotlight,
        max_request_bytes: max_request_bytes.min(MAX_AGUI_REQUEST_BYTES),
        ..AgUiConfig::default()
    };
    let agui_facade = AgUiFacade::new(Arc::new(engine.clone()))
        .with_config(agui_cfg)
        .with_limits(cfg.limits.clone())
        .with_discovery(discovery.as_discovery_service())
        .with_secret_redactor(Arc::clone(&secret_redactor))
        .with_branch_visibility(Arc::clone(&branch_visibility));

    let a2a_backend = extras.a2a_backend_override.unwrap_or_else(|| {
        let mut backend = crate::runtime_m8::ServerA2aTaskBackend::new(
            Arc::clone(&m8_bundle.task_engine),
            Arc::new(gap_core::clock::SystemClock),
        )
        .with_limits(cfg.limits.clone());
        if let Some(text_agent) = extras.a2a_text_agent {
            backend = backend.with_text_agent(text_agent);
        }
        Arc::new(backend)
    });
    let runtime_profile = crate::runtime_m8::build_runtime_profile(cfg);
    let fleet_policy = if cfg.a2a.effective_fleet_introspection_enabled() {
        let authorizer: Arc<dyn gap_a2a::inbound::FleetAuthorizer> =
            Arc::new(crate::runtime_m8::ServerFleetAuthorizer::new(
                m8_bundle.policy_store.clone(),
                cfg.a2a.fleet_introspection.max_trust_tier,
            ));
        let provider: Arc<dyn gap_a2a::inbound::FleetRuntimeProvider> =
            extras.a2a_fleet_provider_override.unwrap_or_else(|| {
                Arc::new(
                    crate::runtime_m8::ServerFleetRuntimeProvider::new(
                        cfg.federation.node_id.clone(),
                        cfg.a2a.runtime_profile,
                    )
                    .with_redactor(Arc::clone(&secret_redactor)),
                )
            });
        gap_a2a::inbound::FleetIntrospectionPolicy::new(cfg.a2a.clone(), authorizer, provider)
            .with_redactor(Arc::clone(&secret_redactor))
    } else {
        gap_a2a::inbound::FleetIntrospectionPolicy::disabled()
    };
    let a2a_facade = gap_a2a::inbound::A2aFacade::new(
        crate::runtime_m8::build_a2a_facade_config(cfg, extras.a2a_base_url.as_deref()),
        Arc::new(crate::runtime_m8::DynA2aTaskBackend::new(a2a_backend)),
        Arc::clone(&discovery.discovery),
        Arc::new(gap_core::clock::SystemClock),
    )
    .with_branch_visibility(branch_visibility)
    .with_runtime_profile(runtime_profile)
    .with_redactor(Arc::clone(&secret_redactor))
    .with_fleet_introspection(fleet_policy);

    let mut built_state = attach_m8(AppState::try_new(
        Arc::clone(&snapshot_handle),
        registry,
        plan_cache,
        transport_config,
        metrics,
    )?)
    .with_registry_handle(Arc::clone(&registry_handle))
    .with_http_module(Arc::new(facade.clone()))
    .with_http_module(Arc::new(a2a_facade))
    .with_http_module(Arc::new(agui_facade));
    if cfg.federation.inbound_enabled {
        built_state = built_state.with_peer_inbound(Arc::clone(&m8_bundle.peer_inbound));
    }
    let app_state = Arc::new(built_state);
    let publisher = Arc::clone(&m8_bundle.publisher);
    let delegated_clients = Arc::clone(&m8_bundle.delegated_clients);
    let dynamic_manager = Arc::new(DynamicBranchManager::new(
        branch_inputs,
        cfg.clone(),
        Arc::clone(&publisher),
        Arc::clone(&registry_handle),
        Arc::clone(&delegated_clients),
        Arc::clone(&secret_redactor),
        batch_embedder_for_dynamic,
    ));
    branch_handles.push(m8_bundle.drift_handle);
    branch_handles.push(Box::new(m8_bundle.publisher));

    let fed_client_ca_pem = if cfg.federation.inbound_enabled
        && let Some(ref ca_ref) = cfg.federation.mtls.ca_cert_secret
    {
        Some(
            server_file
                .resolve_secret(ca_ref, "federation.mtls.ca_cert_secret")?
                .expose_secret()
                .as_bytes()
                .to_vec(),
        )
    } else {
        None
    };

    #[cfg(feature = "http3")]
    let (http3_tls, http3_dev_cert_der) = if let (Some(cert_ref), Some(key_ref)) =
        (&cfg.server.tls_cert_secret, &cfg.server.tls_key_secret)
    {
        let cert_sec = server_file.resolve_secret(cert_ref, "server.tls_cert_secret")?;
        let key_sec = server_file.resolve_secret(key_ref, "server.tls_key_secret")?;
        let tls = Http3TlsConfig::from_pem_with_options(
            cert_sec.expose_secret().as_bytes(),
            key_sec.expose_secret().as_bytes(),
            fed_client_ca_pem.as_deref(),
            cfg.federation.mtls.require_client_cert,
            cfg.server.pqc_tls_mode,
        )
        .map_err(|err| AssembleError::Http3Tls(err.to_string()))?;
        (Some(tls), None)
    } else if cfg.server.http3_listen.is_some() {
        if cfg.profile == Profile::Dev {
            tracing::warn!(
                "`server.http3_listen` configured without TLS secrets in `dev` profile; generating ephemeral self-signed TLS 1.3 certificate"
            );
            let (tls, cert_der) = Http3TlsConfig::self_signed_for_dev_with_options(
                &["localhost".to_owned(), "127.0.0.1".to_owned()],
                fed_client_ca_pem.as_deref(),
                cfg.federation.inbound_enabled && cfg.federation.mtls.require_client_cert,
                cfg.server.pqc_tls_mode,
            )
            .map_err(|err| AssembleError::Http3Tls(err.to_string()))?;
            (Some(tls), Some(cert_der))
        } else {
            return Err(AssembleError::Http3Tls(
                    "`server.http3_listen` requires `server.tls_cert_secret` and `server.tls_key_secret` in `prod` profile"
                        .to_owned(),
                ));
        }
    } else {
        (None, None)
    };
    #[cfg(not(feature = "http3"))]
    if cfg.server.http3_listen.is_some() {
        return Err(AssembleError::Http3Tls(
            "`server.http3_listen` requires `gap-server` feature `http3` (`FED-014`)".to_owned(),
        ));
    }

    let has_server_pem =
        cfg.server.tls_cert_secret.is_some() && cfg.server.tls_key_secret.is_some();
    let has_fed_pem =
        cfg.federation.mtls.cert_secret.is_some() && cfg.federation.mtls.key_secret.is_some();
    let want_tcp_tls = (cfg.federation.inbound_enabled
        && cfg.federation.mtls.require_client_cert
        && (has_server_pem || has_fed_pem))
        || has_server_pem;
    let tcp_tls = if want_tcp_tls {
        let (cert_ref, cert_field, key_ref, key_field) =
            match (&cfg.server.tls_cert_secret, &cfg.server.tls_key_secret) {
                (Some(c), Some(k)) => (c, "server.tls_cert_secret", k, "server.tls_key_secret"),
                _ => match (
                    &cfg.federation.mtls.cert_secret,
                    &cfg.federation.mtls.key_secret,
                ) {
                    (Some(c), Some(k)) => (
                        c,
                        "federation.mtls.cert_secret",
                        k,
                        "federation.mtls.key_secret",
                    ),
                    _ => unreachable!("checked above"),
                },
            };
        let cert_sec = server_file.resolve_secret(cert_ref, cert_field)?;
        let key_sec = server_file.resolve_secret(key_ref, key_field)?;
        Some(
            TcpTlsConfig::from_pem_with_pqc(
                cert_sec.expose_secret().as_bytes(),
                key_sec.expose_secret().as_bytes(),
                fed_client_ca_pem.as_deref(),
                cfg.federation.inbound_enabled && cfg.federation.mtls.require_client_cert,
                cfg.server.pqc_tls_mode,
            )
            .map_err(|err| AssembleError::Http3Tls(err.to_string()))?,
        )
    } else {
        None
    };

    let lan_tls_pem = if let (Some(cert_ref), Some(key_ref)) =
        (&cfg.server.tls_cert_secret, &cfg.server.tls_key_secret)
    {
        let cert_sec = server_file.resolve_secret(cert_ref, "server.tls_cert_secret")?;
        let key_sec = server_file.resolve_secret(key_ref, "server.tls_key_secret")?;
        Some((cert_sec, key_sec))
    } else if let (Some(cert_ref), Some(key_ref)) = (
        &cfg.federation.mtls.cert_secret,
        &cfg.federation.mtls.key_secret,
    ) {
        let cert_sec = server_file.resolve_secret(cert_ref, "federation.mtls.cert_secret")?;
        let key_sec = server_file.resolve_secret(key_ref, "federation.mtls.key_secret")?;
        Some((cert_sec, key_sec))
    } else {
        None
    };

    Ok(Assembled {
        app_state,
        snapshot_handle,
        registry_handle,
        publisher,
        delegated_clients,
        decision_service,
        facade,
        discovery,
        engine,
        draining,
        config: cfg.clone(),
        warnings,
        response_cache,
        snapshot_cache,
        snapshot_cache_outcome,
        state_dir,
        tenant_salt: m8_bundle.tenant_salt,
        lan_tls_pem,
        dynamic_manager,
        branch_handles,
        #[cfg(feature = "http3")]
        http3_tls,
        #[cfg(feature = "http3")]
        http3_dev_cert_der,
        tcp_tls,
    })
}

/// Assembles [`Assembled`] from `server_file` using [`DefaultBranchFactory`].
///
/// # Errors
///
/// Returns [`AssembleError`] on any branch, composition, or configuration error.
pub async fn assemble_default(server_file: &ServerFile) -> Result<Assembled, AssembleError> {
    assemble(server_file, &DefaultBranchFactory).await
}
