//! State directory, signing key persistence, vault adapter, and vector/peer branch builders.

use super::*;

/// Resolves `<state_dir>` matching `gap-cli`: parent of resolved `storage.sqlite_path`, fallback `.gap`.
#[must_use]
pub fn resolve_state_dir(server_file: &ServerFile) -> PathBuf {
    let raw = Path::new(&server_file.config().storage.sqlite_path);
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        server_file.base_dir().join(raw)
    };
    resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| server_file.base_dir().join(".gap"), Path::to_path_buf)
}

/// Resolves or atomically creates `<state_dir>/receipt-signing.key` (`O_CREAT|O_EXCL`, `0o600`,
/// 64 lowercase hex chars + `\n`, refusing symlinks), or loads `audit.signing_key_secret` if set.
///
/// # Errors
///
/// Returns [`AssembleError`] if symlink validation, permission checks, key parsing, or I/O fails.
pub fn load_or_create_signing_key(
    server_file: &ServerFile,
    state_dir: &Path,
) -> Result<(Ed25519SigningKey, [u8; 32]), AssembleError> {
    let redactor = server_file.secret_redactor();
    if let Some(ref secret_ref) = server_file.config().audit.signing_key_secret {
        let sec = server_file.resolve_secret(secret_ref, "audit.signing_key_secret")?;
        let (sk, seed_hex) = parse_hex_signing_key(sec.expose_secret()).map_err(|reason| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "audit.signing_key_secret".to_owned(),
                resolved_path: secret_ref.to_string(),
                reason,
            })
        })?;
        redactor.register_secret(&VaultSecretString::from_slice(&seed_hex));
        let salt = blake3_hash(format!("gap.tenant-salt.v1:{seed_hex}").as_bytes());
        return Ok((sk, salt));
    }

    fs::create_dir_all(state_dir).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "storage.sqlite_path".to_owned(),
            resolved_path: state_dir.display().to_string(),
            reason: err.kind().to_string(),
        })
    })?;

    let load_existing_strict =
        |key_path: &Path| -> Result<(Ed25519SigningKey, [u8; 32]), AssembleError> {
            let meta = fs::symlink_metadata(key_path).map_err(|err| {
                AssembleError::Config(ServerConfigError::BranchFile {
                    field_path: "audit.signing_key_secret".to_owned(),
                    resolved_path: key_path.display().to_string(),
                    reason: err.kind().to_string(),
                })
            })?;
            if meta.file_type().is_symlink() {
                return Err(AssembleError::Config(ServerConfigError::BranchFile {
                    field_path: "audit.signing_key_secret".to_owned(),
                    resolved_path: key_path.display().to_string(),
                    reason: "refusing symlink for receipt-signing.key".to_owned(),
                }));
            }
            let secret = gap_sec::vault::read_secret_file_strict(key_path).map_err(|err| {
            let reason = match err {
                VaultError::InsecurePermissions { mode, .. } => {
                    format!(
                        "insecure permissions {mode:04o} on receipt-signing.key; require 0600 or stricter (SEC-040)"
                    )
                }
                VaultError::InvalidKey { .. } => {
                    "refusing non-regular file or symlink for receipt-signing.key".to_owned()
                }
                other => other.to_string(),
            };
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "audit.signing_key_secret".to_owned(),
                resolved_path: key_path.display().to_string(),
                reason,
            })
        })?;
            let (sk, seed_hex) =
                parse_hex_signing_key(secret.expose_secret()).map_err(|reason| {
                    AssembleError::Config(ServerConfigError::BranchFile {
                        field_path: "audit.signing_key_secret".to_owned(),
                        resolved_path: key_path.display().to_string(),
                        reason,
                    })
                })?;
            redactor.register_secret(&VaultSecretString::from_slice(&seed_hex));
            let salt = blake3_hash(format!("gap.tenant-salt.v1:{seed_hex}").as_bytes());
            Ok((sk, salt))
        };

    let key_path = state_dir.join("receipt-signing.key");
    if fs::symlink_metadata(&key_path).is_ok() {
        return load_existing_strict(&key_path);
    }

    let seed = random_seed_32().map_err(|reason| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "audit.signing_key_secret".to_owned(),
            resolved_path: key_path.display().to_string(),
            reason,
        })
    })?;
    let seed_hex = hex_encode(&seed);
    let generated = Ed25519SigningKey::from_seed(seed).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "audit.signing_key_secret".to_owned(),
            resolved_path: key_path.display().to_string(),
            reason: err.message().to_owned(),
        })
    })?;
    let encoded = format!("{seed_hex}\n");

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    match opts.open(&key_path) {
        Ok(mut file) => {
            file.write_all(encoded.as_bytes()).map_err(|err| {
                AssembleError::Config(ServerConfigError::BranchFile {
                    field_path: "audit.signing_key_secret".to_owned(),
                    resolved_path: key_path.display().to_string(),
                    reason: err.kind().to_string(),
                })
            })?;
            redactor.register_secret(&VaultSecretString::from_slice(&seed_hex));
            let salt = blake3_hash(format!("gap.tenant-salt.v1:{seed_hex}").as_bytes());
            Ok((generated, salt))
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            load_existing_strict(&key_path)
        }
        Err(err) => Err(AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "audit.signing_key_secret".to_owned(),
            resolved_path: key_path.display().to_string(),
            reason: err.kind().to_string(),
        })),
    }
}

pub(crate) fn load_or_create_approval_signing_key_with_receipt(
    server_file: &ServerFile,
    state_dir: &Path,
) -> Result<(Ed25519SigningKey, Ed25519SigningKey, [u8; 32]), AssembleError> {
    let redactor = server_file.secret_redactor();
    let (receipt_sk, tenant_salt) = load_or_create_signing_key(server_file, state_dir)?;
    let approval_sk = if let Some(ref secret_ref) =
        server_file.config().security.approval_signing_key_secret
    {
        let sec = server_file.resolve_secret(secret_ref, "security.approval_signing_key_secret")?;
        let (sk, seed_hex) = parse_hex_signing_key(sec.expose_secret()).map_err(|reason| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.approval_signing_key_secret".to_owned(),
                resolved_path: secret_ref.to_string(),
                reason,
            })
        })?;
        redactor.register_secret(&VaultSecretString::from_slice(&seed_hex));
        let receipt_vk = receipt_sk.verifying_key().map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "audit.signing_key_secret".to_owned(),
                resolved_path: secret_ref.to_string(),
                reason: err.message().to_owned(),
            })
        })?;
        let approval_vk = sk.verifying_key().map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.approval_signing_key_secret".to_owned(),
                resolved_path: secret_ref.to_string(),
                reason: err.message().to_owned(),
            })
        })?;
        if receipt_vk == approval_vk {
            return Err(AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.approval_signing_key_secret".to_owned(),
                resolved_path: secret_ref.to_string(),
                reason: "approval signing key must be distinct from audit receipt signing key (key separation, SEC-040)".to_owned(),
            }));
        }
        sk
    } else {
        // Domain-separated key derived from `tenant_salt` (which is BLAKE3 of the receipt key seed),
        // keeping approval proofs cryptographically isolated from audit receipt signing (`SEC-040`).
        let mut h = blake3::Hasher::new();
        h.update(b"gap.approval-signing-key.v1\0");
        h.update(&tenant_salt);
        let derived_seed = *h.finalize().as_bytes();
        Ed25519SigningKey::from_seed(derived_seed).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.approval_signing_key_secret".to_owned(),
                resolved_path: state_dir.display().to_string(),
                reason: err.message().to_owned(),
            })
        })?
    };
    Ok((receipt_sk, approval_sk, tenant_salt))
}

/// Loads the gateway's dedicated Ed25519 approval signing key (`security.approval_signing_key_secret`),
/// or derives a domain-separated key distinct from the audit receipt signing key (`SEC-040`, `NGC-032`).
///
/// # Errors
///
/// Returns [`AssembleError`] if secret resolution, key parsing, key separation, or I/O fails.
pub fn load_or_create_approval_signing_key(
    server_file: &ServerFile,
    state_dir: &Path,
) -> Result<Ed25519SigningKey, AssembleError> {
    load_or_create_approval_signing_key_with_receipt(server_file, state_dir).map(|(_, a, _)| a)
}

pub(crate) fn load_approval_verifying_key(
    server_file: &ServerFile,
    branch_id: &BranchId,
    redactor: &gap_sec::vault::Redactor,
) -> Result<gap_sec::crypto::Ed25519VerifyingKey, BranchBuildError> {
    let state_dir = resolve_state_dir(server_file);
    let sk = load_or_create_approval_signing_key(server_file, &state_dir).map_err(|err| {
        BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: redactor.redact_error_message(&err.to_string()),
        }
    })?;
    sk.verifying_key()
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: redactor.redact_error_message(err.message()),
        })
}

pub(super) fn random_seed_32() -> Result<[u8; 32], String> {
    let mut seed = [0_u8; 32];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("cannot open /dev/urandom: {e}"))?;
    f.read_exact(&mut seed)
        .map_err(|e| format!("failed reading CSPRNG bytes: {e}"))?;
    Ok(seed)
}

pub(super) fn parse_hex_signing_key(raw: &str) -> Result<(Ed25519SigningKey, String), String> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.len() != 64
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("signing key must be 64 lowercase hex characters".to_owned());
    }
    let mut seed = [0_u8; 32];
    for (idx, pair) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_owned())?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_owned())?;
        seed[idx] = u8::try_from((hi << 4) | lo).map_err(|_| "byte overflow".to_owned())?;
    }
    let sk = Ed25519SigningKey::from_seed(seed).map_err(|e| e.message().to_owned())?;
    Ok((sk, trimmed.to_owned()))
}

/// Resolves a `SecretRef::Vault { provider, name, version }` using env overrides, `GAP_VAULT_*`,
/// or `<base_dir>/.gap/vault/<name>` (`0o600` enforced).
///
/// # Errors
///
/// Returns [`BranchBuildError::SecretResolution`] when no backing secret is configured.
pub fn resolve_vault_reference(
    server_file: &ServerFile,
    provider: &str,
    name: &str,
    version: Option<&str>,
    field_path: &str,
    reference: &str,
) -> Result<SecretString, BranchBuildError> {
    let vault = gap_sec::vault::RedactingVault::new(
        Arc::new(ServerFileVaultAdapter::new(server_file)),
        Arc::clone(server_file.secret_redactor()),
    );
    let candidate = if let Some(v) = version {
        format!("{provider}/{name}@{v}")
    } else {
        format!("{provider}/{name}")
    };
    if let Ok(sec) = vault.get_secret(&candidate) {
        return Ok(SecretString::new(sec.expose_secret().to_owned()));
    }
    if let Ok(sec) = vault.get_secret(&format!("{provider}/{name}")) {
        return Ok(SecretString::new(sec.expose_secret().to_owned()));
    }
    vault
        .get_secret(name)
        .map(|sec| SecretString::new(sec.expose_secret().to_owned()))
        .map_err(|err| BranchBuildError::SecretResolution {
            field_path: field_path.to_owned(),
            reference: reference.to_owned(),
            reason: err.to_string(),
        })
}

/// [`Vault`] implementation backed by `ServerFile` env overrides, `EnvVault("GAP_VAULT_")`,
/// and `<state_dir>/vault/<key>` [`FileVault`].
pub struct ServerFileVaultAdapter {
    pub(super) env_overrides: Option<BTreeMap<String, String>>,
    pub(super) state_vault_dir: PathBuf,
    pub(super) base_dir: PathBuf,
}

impl fmt::Debug for ServerFileVaultAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerFileVaultAdapter")
            .field("state_vault_dir", &self.state_vault_dir)
            .finish()
    }
}

impl ServerFileVaultAdapter {
    /// Constructs a vault adapter anchored to `server_file`.
    #[must_use]
    pub fn new(server_file: &ServerFile) -> Self {
        let state_dir = resolve_state_dir(server_file);
        Self {
            env_overrides: server_file.env_overrides_clone(),
            state_vault_dir: state_dir.join("vault"),
            base_dir: server_file.base_dir().to_path_buf(),
        }
    }

    pub(super) fn normalize_env_suffix(key: &str) -> String {
        let trimmed = key
            .strip_prefix("secret://")
            .unwrap_or(key)
            .split('@')
            .next()
            .unwrap_or(key);
        let mut out = String::with_capacity(trimmed.len());
        for ch in trimmed.chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push('_');
            }
        }
        out
    }
}

impl Vault for ServerFileVaultAdapter {
    fn get_secret(&self, key: &str) -> Result<VaultSecretString, VaultError> {
        if let Some(var) = key.strip_prefix("env://") {
            let val = match &self.env_overrides {
                Some(map) => map.get(var).cloned(),
                None => std::env::var(var).ok(),
            };
            return val
                .filter(|s| !s.is_empty())
                .map(VaultSecretString::new)
                .ok_or_else(|| VaultError::NotFound {
                    key: key.to_owned(),
                });
        }
        if let Some(path_str) = key.strip_prefix("file://") {
            let raw_path = Path::new(path_str);
            let path = if raw_path.is_relative() {
                self.base_dir.join(raw_path)
            } else {
                raw_path.to_path_buf()
            };
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(&self.base_dir);
            let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                VaultError::InvalidKey {
                    key: key.to_owned(),
                }
            })?;
            return FileVault::new(dir).get_secret(name);
        }

        let env_suffix = Self::normalize_env_suffix(key);
        let prefixed = format!("GAP_VAULT_{env_suffix}");
        let env_hit = match &self.env_overrides {
            Some(map) => map.get(&prefixed).cloned().or_else(|| {
                let short = key
                    .rsplit('/')
                    .next()
                    .map(Self::normalize_env_suffix)
                    .map(|s| format!("GAP_VAULT_{s}"));
                short.and_then(|k| map.get(&k).cloned())
            }),
            None => std::env::var(&prefixed).ok().or_else(|| {
                let short = key
                    .rsplit('/')
                    .next()
                    .map(Self::normalize_env_suffix)
                    .map(|s| format!("GAP_VAULT_{s}"));
                short.and_then(|k| std::env::var(&k).ok())
            }),
        };
        if let Some(val) = env_hit.filter(|s| !s.is_empty()) {
            return Ok(VaultSecretString::new(val));
        }

        if let Some(ref map) = self.env_overrides {
            let env_vault = EnvVault::from_map("GAP_VAULT_", map.clone());
            if let Ok(sec) = env_vault.get_secret(key) {
                return Ok(sec);
            }
        } else if let Ok(sec) = EnvVault::with_prefix("GAP_VAULT_").get_secret(key) {
            return Ok(sec);
        }

        let clean_name = key
            .strip_prefix("secret://")
            .unwrap_or(key)
            .split('@')
            .next()
            .unwrap_or(key)
            .rsplit('/')
            .next()
            .unwrap_or(key);
        if self.state_vault_dir.is_dir()
            && let Ok(sec) = FileVault::new(&self.state_vault_dir).get_secret(clean_name)
        {
            return Ok(sec);
        }
        let alt_vault = self.base_dir.join(".gap/vault");
        if alt_vault.is_dir()
            && let Ok(sec) = FileVault::new(alt_vault).get_secret(clean_name)
        {
            return Ok(sec);
        }

        Err(VaultError::NotFound {
            key: key.to_owned(),
        })
    }

    fn get_secret_bytes(&self, key: &str) -> Result<VaultSecretBytes, VaultError> {
        if let Some(path_str) = key.strip_prefix("file://") {
            let raw_path = Path::new(path_str);
            let path = if raw_path.is_relative() {
                self.base_dir.join(raw_path)
            } else {
                raw_path.to_path_buf()
            };
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(&self.base_dir);
            let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                VaultError::InvalidKey {
                    key: key.to_owned(),
                }
            })?;
            return FileVault::new(dir).get_secret_bytes(name);
        }
        if key.strip_prefix("env://").is_none() {
            let clean_name = key
                .strip_prefix("secret://")
                .unwrap_or(key)
                .split('@')
                .next()
                .unwrap_or(key)
                .rsplit('/')
                .next()
                .unwrap_or(key);
            if self.state_vault_dir.is_dir()
                && let Ok(bytes) =
                    FileVault::new(&self.state_vault_dir).get_secret_bytes(clean_name)
            {
                return Ok(bytes);
            }
            let alt_vault = self.base_dir.join(".gap/vault");
            if alt_vault.is_dir()
                && let Ok(bytes) = FileVault::new(alt_vault).get_secret_bytes(clean_name)
            {
                return Ok(bytes);
            }
        }
        self.get_secret(key)
            .map(|s| VaultSecretBytes::new(s.expose_secret().as_bytes().to_vec()))
    }
}

#[allow(dead_code)]
pub(super) fn extract_vector_space_arg(
    arguments: Option<&prost_types::Struct>,
    foreach: &[gap_proto::ngc::v1::VariableSet],
) -> Option<String> {
    let str_field = |st: &prost_types::Struct, key: &str| -> Option<String> {
        match st.fields.get(key)?.kind.as_ref()? {
            prost_types::value::Kind::StringValue(s) if !s.trim().is_empty() => {
                Some(s.trim().to_owned())
            }
            _ => None,
        }
    };
    let from_struct = |st: &prost_types::Struct| -> Option<String> {
        str_field(st, "space").or_else(|| match st.fields.get("input")?.kind.as_ref()? {
            prost_types::value::Kind::StructValue(inner) => str_field(inner, "space"),
            _ => None,
        })
    };
    arguments.and_then(from_struct).or_else(|| {
        foreach
            .iter()
            .find_map(|vs| vs.values.as_ref().and_then(from_struct))
    })
}

#[cfg(feature = "adapter-vector")]
pub(super) struct ServerVectorConnector<B: VectorBackend> {
    pub(super) op_prefix: String,
    pub(super) inner: VectorConnector<B>,
    pub(super) has_spaces: AtomicBool,
}

#[cfg(feature = "adapter-vector")]
impl<B: VectorBackend> ServerVectorConnector<B> {
    pub(super) fn new(branch_id: &str, inner: VectorConnector<B>, has_spaces: bool) -> Self {
        Self {
            op_prefix: format!("{branch_id}."),
            inner,
            has_spaces: AtomicBool::new(has_spaces),
        }
    }

    pub(super) fn strip_op_prefix(&self, op: &str) -> String {
        op.strip_prefix(&self.op_prefix).unwrap_or(op).to_owned()
    }

    pub(super) async fn ensure_spaces_if_needed(&self, scope: &CallScope) {
        if !self.has_spaces.load(Ordering::Acquire)
            && let Ok(spaces) = self.inner.introspect_spaces(scope).await
            && !spaces.is_empty()
        {
            self.has_spaces.store(true, Ordering::Release);
        }
    }

    pub(super) async fn refresh_space_or_catalog(
        &self,
        arguments: Option<&prost_types::Struct>,
        foreach: &[gap_proto::ngc::v1::VariableSet],
        scope: &CallScope,
    ) -> bool {
        if let Some(space_name) = extract_vector_space_arg(arguments, foreach)
            && self
                .inner
                .introspect_space(&space_name, scope)
                .await
                .is_ok()
        {
            self.has_spaces.store(true, Ordering::Release);
            return true;
        }
        if let Ok(spaces) = self.inner.introspect_spaces(scope).await
            && !spaces.is_empty()
        {
            self.has_spaces.store(true, Ordering::Release);
            return true;
        }
        false
    }
}

#[cfg(feature = "adapter-vector")]
impl<B: VectorBackend> Connector for ServerVectorConnector<B> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        self.inner.describe(request, scope).await
    }

    async fn query(
        &self,
        mut request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        request.operation = self.strip_op_prefix(&request.operation);
        self.ensure_spaces_if_needed(&scope).await;
        match self.inner.query(request.clone(), scope.clone()).await {
            Err(info) if info.code == NgcErrorCode::PermissionDenied => {
                if self
                    .refresh_space_or_catalog(request.arguments.as_ref(), &request.foreach, &scope)
                    .await
                {
                    return self.inner.query(request, scope).await;
                }
                Err(info)
            }
            other => other,
        }
    }

    async fn mutate(
        &self,
        mut request: MutateRequest,
        scope: CallScope,
    ) -> NgcResult<MutateResponse> {
        request.operation = self.strip_op_prefix(&request.operation);
        self.ensure_spaces_if_needed(&scope).await;
        match self.inner.mutate(request.clone(), scope.clone()).await {
            Err(info) if info.code == NgcErrorCode::PermissionDenied => {
                if self
                    .refresh_space_or_catalog(request.arguments.as_ref(), &[], &scope)
                    .await
                {
                    return self.inner.mutate(request, scope).await;
                }
                Err(info)
            }
            other => other,
        }
    }

    async fn health(&self, request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        self.inner.health(request, scope).await
    }

    async fn explain(
        &self,
        mut request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<ExplainResponse> {
        request.operation = self.strip_op_prefix(&request.operation);
        self.ensure_spaces_if_needed(&scope).await;
        match self.inner.explain(request.clone(), scope.clone()).await {
            Err(info) if info.code == NgcErrorCode::PermissionDenied => {
                if self
                    .refresh_space_or_catalog(request.arguments.as_ref(), &request.foreach, &scope)
                    .await
                {
                    return self.inner.explain(request, scope).await;
                }
                Err(info)
            }
            other => other,
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "adapter-vector")]
pub(super) async fn finish_vector_branch<B: VectorBackend>(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &VectorBranchSpec,
    vault: Arc<dyn Vault>,
    redactor: Arc<gap_sec::vault::Redactor>,
    build_backend: impl Fn(&VectorConfig, Arc<dyn Vault>, Arc<gap_sec::vault::Redactor>) -> NgcResult<B>,
) -> Result<BranchRuntime, BranchBuildError> {
    let mut vcfg = VectorConfig::from_branch_spec(branch_id.as_str(), spec, trust_tier, Vec::new())
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!("branches[{branch_index}].vector invalid: {err}"),
        })?;
    vcfg.require_tenant_id = true;

    let approval_vk = load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let backend_init =
        build_backend(&vcfg, Arc::clone(&vault), Arc::clone(&redactor)).map_err(|err| {
            BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: redactor.redact_error_message(err.message()),
            }
        })?;
    let conn_init =
        VectorConnector::new(vcfg, backend_init).with_approval_verifying_key(approval_vk.clone());

    let mut intro_scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    intro_scope.tenant_id = server_file
        .config()
        .gateway
        .default_tenant
        .as_str()
        .to_owned();
    let discovered = conn_init
        .introspect_spaces(&intro_scope)
        .await
        .unwrap_or_default();

    if !discovered.is_empty()
        && let Ok(mut vcfg_full) =
            VectorConfig::from_branch_spec(branch_id.as_str(), spec, trust_tier, discovered)
    {
        vcfg_full.require_tenant_id = true;
        if let Ok(backend_full) = build_backend(&vcfg_full, vault, Arc::clone(&redactor)) {
            let conn_full = VectorConnector::new(vcfg_full, backend_full)
                .with_approval_verifying_key(approval_vk);
            let wrapped = ServerVectorConnector::new(branch_id.as_str(), conn_full, true);
            return wrap_connector_with_redactor(branch_id, wrapped, &redactor).await;
        }
    }

    let wrapped = ServerVectorConnector::new(branch_id.as_str(), conn_init, false);
    wrap_connector_with_redactor(branch_id, wrapped, server_file.secret_redactor().as_ref()).await
}

/// Builds a vector store branch via [`VectorConnector`] (`VEC-001`..`VEC-012`).
///
/// # Errors
///
/// Returns [`BranchBuildError`] if config validation, vault/TLS setup, or `Describe` fails.
#[cfg(feature = "adapter-vector")]
pub async fn build_default_vector_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &VectorBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    if let Some(ref sref) = spec.auth.secret {
        let _ = server_file.resolve_secret(
            sref,
            &format!("branches[{branch_index}].vector.auth.secret"),
        )?;
    }
    if let Some(ref sref) = spec.tls_ca_secret {
        let _ = server_file.resolve_secret(
            sref,
            &format!("branches[{branch_index}].vector.tls_ca_secret"),
        )?;
    }
    if let Some(ref sref) = spec.tls_cert_secret {
        let _ = server_file.resolve_secret(
            sref,
            &format!("branches[{branch_index}].vector.tls_cert_secret"),
        )?;
    }
    if let Some(ref sref) = spec.tls_key_secret {
        let _ = server_file.resolve_secret(
            sref,
            &format!("branches[{branch_index}].vector.tls_key_secret"),
        )?;
    }

    let redactor = Arc::clone(server_file.secret_redactor());
    let vault: Arc<dyn Vault> = Arc::new(gap_sec::vault::RedactingVault::new(
        Arc::new(ServerFileVaultAdapter::new(server_file)),
        Arc::clone(&redactor),
    ));
    match spec.backend {
        VectorBackendKind::Qdrant => {
            finish_vector_branch(
                server_file,
                branch_index,
                branch_id,
                trust_tier,
                spec,
                vault,
                redactor,
                QdrantBackend::with_vault_and_redactor,
            )
            .await
        }
        VectorBackendKind::Chroma => {
            finish_vector_branch(
                server_file,
                branch_index,
                branch_id,
                trust_tier,
                spec,
                vault,
                redactor,
                ChromaBackend::with_vault_and_redactor,
            )
            .await
        }
        VectorBackendKind::Pgvector => {
            finish_vector_branch(
                server_file,
                branch_index,
                branch_id,
                trust_tier,
                spec,
                vault,
                redactor,
                PgVectorBackend::with_vault_and_redactor,
            )
            .await
        }
    }
}

/// Stub error constructor when `adapter-vector` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-vector"))]
pub async fn build_default_vector_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &VectorBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason:
            "branch protocol `vector` requires `gap-server` feature `adapter-vector` (`FED-014`)"
                .to_owned(),
    })
}

/// Stub error constructor when `adapter-peer` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-peer"))]
pub(super) type PeerConnectorParts = ();

/// Stub error constructor when `adapter-peer` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-peer"))]
#[allow(dead_code)]
pub(super) fn build_peer_connector_parts(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &PeerBranchSpec,
) -> Result<PeerConnectorParts, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `peer` requires `gap-server` feature `adapter-peer` (`FED-014`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-peer` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-peer"))]
pub async fn build_default_peer_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &PeerBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `peer` requires `gap-server` feature `adapter-peer` (`FED-014`)"
            .to_owned(),
    })
}

#[cfg(feature = "adapter-peer")]
pub(super) type PeerConnectorParts = (
    PeerConnectorConfig,
    Arc<gap_sec::vault::Redactor>,
    Option<Arc<PeerTokenExchanger>>,
    Option<TlsClientConfig>,
);

#[cfg(feature = "adapter-peer")]
pub(super) fn build_peer_tls_client_config(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &PeerBranchSpec,
    redactor: &Arc<gap_sec::vault::Redactor>,
    endpoint: &str,
    sts_endpoint: Option<&str>,
) -> Result<Option<TlsClientConfig>, BranchBuildError> {
    let cfg = server_file.config();
    let endpoint_is_https = endpoint.starts_with("https://");
    let sts_is_https = sts_endpoint.is_some_and(|e| e.starts_with("https://"));
    let is_https = endpoint_is_https || sts_is_https;
    let has_branch_tls = spec.tls_ca_secret.is_some()
        || spec.tls_cert_secret.is_some()
        || spec.tls_key_secret.is_some();
    if !is_https && !has_branch_tls {
        return Ok(None);
    }

    let vault = gap_sec::vault::RedactingVault::new(
        Arc::new(ServerFileVaultAdapter::new(server_file)),
        Arc::clone(redactor),
    );
    let mut mtls_cfg = cfg.federation.mtls.clone();
    if !endpoint_is_https {
        mtls_cfg.require_client_cert = false;
    }
    let material = PeerMtlsMaterial::load_from_vault(&vault, &mtls_cfg, Some(spec), redactor)
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!(
                "branches[{branch_index}].peer TLS material invalid: {}",
                redactor.redact_error_message(err.message())
            ),
        })?;
    let Some(ca_bytes) = material.ca_cert.as_ref() else {
        if is_https {
            return Err(BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: "https:// peer endpoint requires `tls_ca_secret` or `federation.mtls.ca_cert_secret`".to_owned(),
            });
        }
        return Ok(None);
    };
    let tls_cfg = TlsClientConfig::from_pem(
        ca_bytes.expose_secret(),
        material.client_cert.as_ref().map(|b| b.expose_secret()),
        material.client_key.as_ref().map(|b| b.expose_secret()),
    )
    .and_then(|cfg| cfg.with_pinned_spiffe_id(spec.pinned_spiffe_id.clone()))
    .map_err(|err| BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: format!(
            "branches[{branch_index}].peer TLS config invalid: {}",
            redactor.redact_error_message(&err.to_string())
        ),
    })?;
    Ok(Some(tls_cfg))
}

#[cfg(feature = "adapter-peer")]
pub(super) async fn connect_pinned_grpc_channel(
    pcfg: &PeerConnectorConfig,
    endpoint_uri: &str,
    tls: Option<&TlsClientConfig>,
    redactor: &gap_sec::vault::Redactor,
    timeout: Duration,
) -> Result<Channel, String> {
    let policy =
        gap_ngc_peer::build_egress_policy(&pcfg.endpoint, pcfg.allow_insecure, &pcfg.egress_allow)
            .map_err(|e| redactor.redact_error_message(e.message()))?;
    let guard = gap_sec::egress::EgressGuard::new(policy);
    gap_net::connect_pinned_grpc_channel(endpoint_uri, &guard, tls.cloned(), timeout)
        .await
        .map_err(|e| redactor.redact_error_message(&e.to_string()))
}

#[cfg(feature = "adapter-peer")]
pub(super) fn build_peer_connector_parts(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &PeerBranchSpec,
) -> Result<PeerConnectorParts, BranchBuildError> {
    let cfg = server_file.config();
    let pcfg = PeerConnectorConfig::from_branch_spec(branch_id, spec, &cfg.federation, trust_tier)
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: format!("branches[{branch_index}].peer invalid: {err}"),
        })?;

    let redactor = Arc::clone(server_file.secret_redactor());
    let tls_cfg = build_peer_tls_client_config(
        server_file,
        branch_index,
        branch_id,
        spec,
        &redactor,
        &pcfg.endpoint,
        cfg.federation.token_exchange.endpoint.as_deref(),
    )?;
    let token_exchanger = if let Some(endpoint) = cfg.federation.token_exchange.endpoint.as_deref()
    {
        let client_secret = match &cfg.federation.token_exchange.client_secret {
            Some(sref) => {
                let sec =
                    server_file.resolve_secret(sref, "federation.token_exchange.client_secret")?;
                redactor.register_secret(&VaultSecretString::from_slice(sec.expose_secret()));
                Some(gap_core::secret::Secret::new(
                    sec.expose_secret().to_owned(),
                ))
            }
            None => None,
        };
        let mut sts_transport = EgressStsTransport::new(
            endpoint,
            pcfg.allow_insecure,
            pcfg.egress_allow.clone(),
            cfg.federation.token_exchange.client_id.clone(),
            client_secret,
            pcfg.request_timeout,
        )
        .map_err(|err| BranchBuildError::ConnectorInit {
            branch_id: branch_id.clone(),
            reason: redactor.redact_error_message(err.message()),
        })?
        .with_redactor(Arc::clone(&redactor));
        if let Some(ref tls) = tls_cfg {
            let sts_tls =
                tls.with_pinned_spiffe_id(None)
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: format!(
                            "branches[{branch_index}].peer STS TLS config invalid: {err}"
                        ),
                    })?;
            sts_transport = sts_transport.with_tls_config(sts_tls);
        }
        let assertion = server_file
            .env_overrides_clone()
            .and_then(|m| m.get("GAP_PEER_SUBJECT_ASSERTION").cloned())
            .or_else(|| std::env::var("GAP_PEER_SUBJECT_ASSERTION").ok())
            .unwrap_or_else(|| format!("urn:gap:node:{}", cfg.federation.node_id));
        Some(Arc::new(PeerTokenExchanger::new(
            Arc::new(sts_transport),
            Arc::new(SystemClock),
            Arc::clone(&redactor),
            gap_core::secret::Secret::new(assertion),
        )))
    } else {
        None
    };

    Ok((pcfg, redactor, token_exchanger, tls_cfg))
}

#[cfg(feature = "adapter-peer")]
fn bounded_stdio_client_config(cfg: &GapConfig) -> gap_ngc_sdk::stdio::StdioClientConfig {
    let default = gap_ngc_sdk::stdio::StdioClientConfig::default();
    let max_request_bytes = usize::try_from(cfg.limits.max_request_body_bytes)
        .ok()
        .filter(|&n| n > 0)
        .unwrap_or(default.max_request_bytes);
    let max_response_bytes = usize::try_from(cfg.limits.max_response_body_bytes)
        .ok()
        .filter(|&n| n > 0)
        .unwrap_or(default.max_response_bytes);
    gap_ngc_sdk::stdio::StdioClientConfig {
        max_request_bytes,
        max_response_bytes,
        ..default
    }
}

/// Builds an outbound federated peer GAP node branch via [`PeerConnector`] (`FED-001`..`FED-010`, `FED-020`..`FED-022`).
///
/// # Errors
///
/// Returns [`BranchBuildError`] if config validation, STS token exchange setup, transport init, or
/// `Describe` fails.
#[cfg(feature = "adapter-peer")]
pub async fn build_default_peer_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &PeerBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (pcfg, redactor, token_exchanger, tls_cfg) =
        build_peer_connector_parts(server_file, branch_index, branch_id, trust_tier, spec)?;
    let cfg = server_file.config();

    match spec.transport {
        PeerTransportKind::Http => {
            let mut transport =
                HttpPeerTransport::from_config_with_redactor(&pcfg, Arc::clone(&redactor))
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: err.message().to_owned(),
                    })?;
            if let Some(ref tls) = tls_cfg {
                transport = transport.with_tls_config(tls.clone());
            }
            let connector = PeerConnector::with_security(
                pcfg,
                transport,
                Arc::clone(&redactor),
                token_exchanger,
            )
            .map_err(|err| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: err.to_string(),
            })?;
            wrap_connector_with_redactor(branch_id, connector, &redactor).await
        }
        PeerTransportKind::Grpc => {
            let timeout = pcfg.request_timeout.min(Duration::from_secs(10));
            let channel = connect_pinned_grpc_channel(
                &pcfg,
                &pcfg.endpoint,
                tls_cfg.as_ref(),
                &redactor,
                timeout,
            )
            .await
            .map_err(|reason| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason,
            })?;
            let client = GrpcClient::from_channel(channel);
            let transport = GrpcPeerTransport::new(client)
                .with_redactor(Arc::clone(&redactor), Some(pcfg.endpoint.clone()));
            let connector = PeerConnector::with_security(
                pcfg,
                transport,
                Arc::clone(&redactor),
                token_exchanger,
            )
            .map_err(|err| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: err.to_string(),
            })?;
            wrap_connector_with_redactor(branch_id, connector, &redactor).await
        }
        PeerTransportKind::Unix => {
            let client_cfg = bounded_stdio_client_config(cfg);
            let mut uds_cfg =
                gap_ngc_peer::UdsPeerConfig::from_endpoint(&pcfg.endpoint).map_err(|err| {
                    BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: redactor.redact_error_message(&err.to_string()),
                    }
                })?;
            uds_cfg.client_config = client_cfg;
            uds_cfg.redactor = Arc::clone(&redactor);
            uds_cfg.endpoint_hint = Some(pcfg.endpoint.clone());
            let transport = gap_ngc_peer::UdsPeerTransport::new(uds_cfg);
            let connector = PeerConnector::with_security(
                pcfg,
                transport,
                Arc::clone(&redactor),
                token_exchanger,
            )
            .map_err(|err| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: redactor.redact_error_message(&err.to_string()),
            })?;
            wrap_connector_with_redactor(branch_id, connector, &redactor).await
        }
        PeerTransportKind::Stdio => {
            let client_cfg = bounded_stdio_client_config(cfg);
            let parsed =
                gap_core::transport_mode::EndpointUri::parse(&pcfg.endpoint).map_err(|err| {
                    BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: redactor.redact_error_message(&err.to_string()),
                    }
                })?;
            let binary_path = parsed
                .path()
                .filter(|p| parsed.host().is_none() && p.starts_with('/'))
                .map(PathBuf::from)
                .ok_or_else(|| BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!(
                        "branches[{branch_index}].peer stdio endpoint requires an absolute path (FED-021)"
                    ),
                })?;
            let sha256 = spec.sha256.as_deref().ok_or_else(|| {
                BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: format!(
                        "branches[{branch_index}].peer requires `sha256` for stdio transport (SEC-062)"
                    ),
                }
            })?;
            let mut allow_list = gap_sec::manifest::ExecAllowList::new();
            allow_list
                .register(&binary_path, Some(sha256))
                .map_err(|err| BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: redactor.redact_error_message(&err.to_string()),
                })?;
            let launcher = gap_sec::sandbox::SandboxLauncher::new(allow_list);
            let work_dir = server_file.base_dir().to_path_buf();
            let idle_ttl = Duration::from_millis(
                spec.idle_ttl_ms
                    .unwrap_or(cfg.transport_modes.local_ipc.stdio_idle_ttl_ms),
            );
            let mut stdio_cfg =
                gap_ngc_peer::StdioPeerConfig::new(binary_path, trust_tier, work_dir, launcher)
                    .with_args(spec.args.clone())
                    .with_idle_ttl(idle_ttl)
                    .with_client_config(client_cfg);
            stdio_cfg.redactor = Arc::clone(&redactor);
            stdio_cfg.endpoint_hint = Some(pcfg.endpoint.clone());
            let transport = gap_ngc_peer::StdioPeerTransport::new(stdio_cfg).map_err(|err| {
                BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: redactor.redact_error_message(&err.to_string()),
                }
            })?;
            let connector = PeerConnector::with_security(
                pcfg,
                transport,
                Arc::clone(&redactor),
                token_exchanger,
            )
            .map_err(|err| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: redactor.redact_error_message(&err.to_string()),
            })?;
            wrap_connector_with_redactor(branch_id, connector, &redactor).await
        }
        PeerTransportKind::Ssh => {
            let client_cfg = bounded_stdio_client_config(cfg);
            let parsed =
                gap_core::transport_mode::EndpointUri::parse(&pcfg.endpoint).map_err(|err| {
                    BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: redactor.redact_error_message(&err.to_string()),
                    }
                })?;
            let remote_command = match parsed.path() {
                Some(p) if !spec.args.is_empty() => {
                    let mut cmd = Vec::with_capacity(spec.args.len() + 1);
                    cmd.push(p.to_owned());
                    cmd.extend(spec.args.iter().cloned());
                    cmd
                }
                _ => spec.args.clone(),
            };
            let idle_ttl = Duration::from_millis(
                spec.idle_ttl_ms
                    .unwrap_or(cfg.transport_modes.local_ipc.stdio_idle_ttl_ms),
            );
            let mut ssh_cfg =
                gap_ngc_peer::SshPeerConfig::from_endpoint(&pcfg.endpoint, remote_command)
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch_id.clone(),
                        reason: redactor.redact_error_message(&err.to_string()),
                    })?;
            if let Some(ref id_file) = spec.ssh_identity_file {
                ssh_cfg = ssh_cfg.with_identity_file(PathBuf::from(id_file));
            }
            if let Some(ref kh_file) = spec.ssh_known_hosts_file {
                ssh_cfg = ssh_cfg.with_known_hosts_file(PathBuf::from(kh_file));
            }
            ssh_cfg = ssh_cfg.with_idle_ttl(idle_ttl);
            ssh_cfg.client_config = client_cfg;
            ssh_cfg.redactor = Arc::clone(&redactor);
            ssh_cfg.endpoint_hint = Some(pcfg.endpoint.clone());
            let transport = gap_ngc_peer::SshPeerTransport::new(ssh_cfg).map_err(|err| {
                BranchBuildError::ConnectorInit {
                    branch_id: branch_id.clone(),
                    reason: redactor.redact_error_message(&err.to_string()),
                }
            })?;
            let connector = PeerConnector::with_security(
                pcfg,
                transport,
                Arc::clone(&redactor),
                token_exchanger,
            )
            .map_err(|err| BranchBuildError::ConnectorInit {
                branch_id: branch_id.clone(),
                reason: redactor.redact_error_message(&err.to_string()),
            })?;
            wrap_connector_with_redactor(branch_id, connector, &redactor).await
        }
    }
}
