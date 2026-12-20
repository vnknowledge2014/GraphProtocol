//! Cedar policy compilation, auto-approve loading, and audit sequencer/anchor hook.

use super::*;

const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn canonical_policy_dir(
    server_file: &ServerFile,
) -> Result<Option<(PathBuf, PathBuf)>, AssembleError> {
    let cfg = server_file.config();
    let raw_dir = Path::new(&cfg.security.policy_dir);
    let is_abs = raw_dir.is_absolute();
    let joined = if is_abs {
        raw_dir.to_path_buf()
    } else {
        server_file.base_dir().join(raw_dir)
    };
    if !joined.exists() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&joined).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: joined.display().to_string(),
            reason: err.kind().to_string(),
        })
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: joined.display().to_string(),
            reason: "policy_dir must be a real directory (symlinks rejected)".to_owned(),
        }));
    }
    let canon_dir = fs::canonicalize(&joined).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: joined.display().to_string(),
            reason: err.kind().to_string(),
        })
    })?;
    if !is_abs {
        let canon_base = fs::canonicalize(server_file.base_dir()).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.policy_dir".to_owned(),
                resolved_path: joined.display().to_string(),
                reason: err.kind().to_string(),
            })
        })?;
        if !canon_dir.starts_with(&canon_base) {
            return Err(AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.policy_dir".to_owned(),
                resolved_path: joined.display().to_string(),
                reason: "relative security.policy_dir escapes config base directory".to_owned(),
            }));
        }
    }
    Ok(Some((joined, canon_dir)))
}

fn read_contained_policy_file(canon_dir: &Path, path: &Path) -> Result<String, AssembleError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: path.display().to_string(),
            reason: err.kind().to_string(),
        })
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: path.display().to_string(),
            reason: "policy file must be a regular non-symlink file".to_owned(),
        }));
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return Err(AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: path.display().to_string(),
            reason: "policy file exceeds maximum allowed size".to_owned(),
        }));
    }
    let canon_file = fs::canonicalize(path).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: path.display().to_string(),
            reason: err.kind().to_string(),
        })
    })?;
    if !canon_file.starts_with(canon_dir) {
        return Err(AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: path.display().to_string(),
            reason: "policy file escapes security.policy_dir".to_owned(),
        }));
    }
    fs::read_to_string(&canon_file).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: path.display().to_string(),
            reason: err.kind().to_string(),
        })
    })
}

/// Compiles [`PolicyStore`] from `[security].policy_dir` whenever `schema.cedarschema` exists
/// (`Dev` and `Prod`), falling back to [`PolicyStore::default_builtin`] in `Prod`, and remaining
/// permissive (`None`) in `Dev` when no `policy_dir` schema is present (`TEST_READY.md` #4).
///
/// # Errors
///
/// Returns [`AssembleError::Config`] if a present `policy_dir` fails Cedar schema/policy compilation.
pub fn load_policy_store(
    server_file: &ServerFile,
) -> Result<Option<Arc<PolicyStore>>, AssembleError> {
    let cfg = server_file.config();
    let dir_pair = canonical_policy_dir(server_file)?;
    let (policy_dir, canon_dir_opt) = match dir_pair {
        Some((p, c)) => (p, Some(c)),
        None => {
            let raw_dir = Path::new(&cfg.security.policy_dir);
            let p = if raw_dir.is_absolute() {
                raw_dir.to_path_buf()
            } else {
                server_file.base_dir().join(raw_dir)
            };
            (p, None)
        }
    };
    let schema_path = policy_dir.join("schema.cedarschema");

    if let Some(canon_dir) = canon_dir_opt.as_deref()
        && fs::symlink_metadata(&schema_path).is_ok()
    {
        let schema_src = read_contained_policy_file(canon_dir, &schema_path)?;

        let mut cedar_files = Vec::new();
        let entries = fs::read_dir(canon_dir).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.policy_dir".to_owned(),
                resolved_path: policy_dir.display().to_string(),
                reason: err.kind().to_string(),
            })
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                AssembleError::Config(ServerConfigError::BranchFile {
                    field_path: "security.policy_dir".to_owned(),
                    resolved_path: policy_dir.display().to_string(),
                    reason: err.kind().to_string(),
                })
            })?;
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("cedar")
                && p.file_name().and_then(|n| n.to_str()) != Some("auto-approve.cedar")
            {
                cedar_files.push(p);
            }
        }
        cedar_files.sort();

        let mut sources = Vec::with_capacity(cedar_files.len());
        for p in &cedar_files {
            sources.push(read_contained_policy_file(canon_dir, p)?);
        }
        let slices: Vec<&str> = sources.iter().map(String::as_str).collect();
        let compiled = CompiledPolicySet::compile(&schema_src, &slices).map_err(|err| {
            AssembleError::Config(ServerConfigError::BranchFile {
                field_path: "security.policy_dir".to_owned(),
                resolved_path: policy_dir.display().to_string(),
                reason: err.message().to_owned(),
            })
        })?;
        return Ok(Some(Arc::new(PolicyStore::new(compiled))));
    }

    if cfg.security.policy_dir != "policies" || policy_dir.is_dir() {
        return Err(AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: policy_dir.display().to_string(),
            reason: "missing schema.cedarschema in security.policy_dir".to_owned(),
        }));
    }

    match cfg.profile {
        Profile::Prod => {
            let compiled =
                CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[]).map_err(|err| {
                    AssembleError::Config(ServerConfigError::BranchFile {
                        field_path: "security.policy_dir".to_owned(),
                        resolved_path: policy_dir.display().to_string(),
                        reason: err.message().to_owned(),
                    })
                })?;
            Ok(Some(Arc::new(PolicyStore::new(compiled))))
        }
        Profile::Dev => Ok(None),
    }
}

/// Compiles optional `auto-approve.cedar` from `[security].policy_dir` (`RUN-070`).
///
/// Returns `Ok(None)` when either `schema.cedarschema` or `auto-approve.cedar` is absent.
///
/// # Errors
///
/// Returns [`AssembleError::Config`] if `auto-approve.cedar` fails to read or compile.
pub fn load_auto_approve_policies(
    server_file: &ServerFile,
) -> Result<Option<Arc<CompiledPolicySet>>, AssembleError> {
    let Some((_, canon_dir)) = canonical_policy_dir(server_file)? else {
        return Ok(None);
    };
    let schema_path = canon_dir.join("schema.cedarschema");
    let auto_path = canon_dir.join("auto-approve.cedar");
    if fs::symlink_metadata(&schema_path).is_err() || fs::symlink_metadata(&auto_path).is_err() {
        return Ok(None);
    }
    let schema_src = read_contained_policy_file(&canon_dir, &schema_path)?;
    let auto_src = read_contained_policy_file(&canon_dir, &auto_path)?;
    let compiled = CompiledPolicySet::compile(&schema_src, &[&auto_src]).map_err(|err| {
        AssembleError::Config(ServerConfigError::BranchFile {
            field_path: "security.policy_dir".to_owned(),
            resolved_path: auto_path.display().to_string(),
            reason: err.message().to_owned(),
        })
    })?;
    Ok(Some(Arc::new(compiled)))
}

/// Structured `DecisionLogger` emitting Cedar decisions to `tracing` without exposing determining policy IDs to HTTP callers (`SEC-024`, `SEC-023`).
#[derive(Debug, Default)]
pub struct TracingDecisionLogger;

impl DecisionLogger for TracingDecisionLogger {
    fn record(&self, entry: DecisionLogEntry) {
        tracing::info!(
            target: "gap::authz::decision",
            request_id = %entry.request_id,
            action = ?entry.action,
            resource_id = %entry.resource_id,
            decision = ?entry.decision,
            policy_version = %entry.policy_version_hex,
            determining_policy_ids = ?entry.determining_policy_ids,
            "cedar decision"
        );
    }
}

pub(super) const MAX_ASYNC_RECEIPT_CACHE: usize = 4096;

pub(super) enum AsyncReceiptEntry {
    Pending {
        handle: ReceiptCompletionHandle,
        spec: Option<Box<AsyncReceiptSpec>>,
        tx: tokio::sync::watch::Sender<Option<Result<Value, String>>>,
        spawned: bool,
    },
    Finalized(Value),
    Failed(String),
}

#[derive(Default)]
pub(super) struct AsyncReceiptStore {
    pub(super) entries: BTreeMap<(TenantScope, String), AsyncReceiptEntry>,
    pub(super) order: VecDeque<(TenantScope, String)>,
}

impl AsyncReceiptStore {
    pub(super) fn insert_pending(
        &mut self,
        key: (TenantScope, String),
        handle: ReceiptCompletionHandle,
    ) {
        while self.entries.len() >= MAX_ASYNC_RECEIPT_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        let (tx, _rx) = tokio::sync::watch::channel(None);
        self.entries.insert(
            key,
            AsyncReceiptEntry::Pending {
                handle,
                spec: None,
                tx,
                spawned: false,
            },
        );
    }

    pub(super) fn mark_finalized(&mut self, key: &(TenantScope, String), val: Value) {
        if let Some(entry) = self.entries.get_mut(key) {
            *entry = AsyncReceiptEntry::Finalized(val);
        } else {
            while self.entries.len() >= MAX_ASYNC_RECEIPT_CACHE {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
            self.entries
                .insert(key.clone(), AsyncReceiptEntry::Finalized(val));
        }
    }

    pub(super) fn mark_failed(&mut self, key: &(TenantScope, String), err: String) {
        if let Some(entry) = self.entries.get_mut(key) {
            *entry = AsyncReceiptEntry::Failed(err);
        } else {
            while self.entries.len() >= MAX_ASYNC_RECEIPT_CACHE {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
            self.entries
                .insert(key.clone(), AsyncReceiptEntry::Failed(err));
        }
    }
}

/// Bridges `NonBlockingAuditSequencer` + `AnchorScheduler` to `gap_transport::AuditSequencerHook`.
pub struct ServerAuditSequencerHook {
    pub(super) sequencer: Arc<NonBlockingAuditSequencer>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) anchor_state: Arc<Mutex<AnchorTrackerState>>,
    pub(super) async_receipts: Arc<Mutex<AsyncReceiptStore>>,
    pub(super) secret_redactor: Arc<gap_sec::vault::Redactor>,
}

pub(super) struct AnchorTrackerState {
    pub(super) scheduler: AnchorScheduler,
    pub(super) last_anchored_seq: BTreeMap<String, u64>,
    pub(super) chain_locks: BTreeMap<String, Arc<Mutex<()>>>,
}

impl fmt::Debug for ServerAuditSequencerHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerAuditSequencerHook")
            .finish_non_exhaustive()
    }
}

impl ServerAuditSequencerHook {
    /// Wraps `sequencer` with an [`AnchorScheduler`] configured for `anchor_interval_secs`.
    #[must_use]
    pub fn new(
        sequencer: Arc<NonBlockingAuditSequencer>,
        clock: Arc<dyn Clock>,
        anchor_interval_secs: u64,
    ) -> Self {
        Self {
            sequencer,
            clock,
            anchor_state: Arc::new(Mutex::new(AnchorTrackerState {
                scheduler: AnchorScheduler::new(anchor_interval_secs),
                last_anchored_seq: BTreeMap::new(),
                chain_locks: BTreeMap::new(),
            })),
            async_receipts: Arc::new(Mutex::new(AsyncReceiptStore::default())),
            secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
        }
    }

    /// Attaches the shared gateway [`gap_sec::vault::Redactor`] used when signing and emitting
    /// execution receipts (`SEC-041`, `ADR-034`, `INV-15`).
    #[must_use]
    pub fn with_secret_redactor(mut self, secret_redactor: Arc<gap_sec::vault::Redactor>) -> Self {
        self.secret_redactor = secret_redactor;
        self
    }
}

pub(super) struct AnchorSequencerCtx<'a> {
    pub(super) sequencer: &'a NonBlockingAuditSequencer,
    pub(super) anchor_state: &'a Mutex<AnchorTrackerState>,
    pub(super) clock: &'a dyn Clock,
}

pub(super) fn maybe_anchor_and_inclusion_proof_with(
    ctx: AnchorSequencerCtx<'_>,
    tenant: &TenantId,
    seq: u64,
    signing_key: &Ed25519SigningKey,
    key_id: &str,
    pseudonymous_chain_id: bool,
) -> Result<Option<AnchorProof>, GapError> {
    let AnchorSequencerCtx {
        sequencer,
        anchor_state,
        clock,
    } = ctx;
    let chain = AuditChain::Tenant(tenant.scope());
    let chain_key = format!("tenant:{}", tenant.as_str());
    let now = clock.now_timestamp();

    // Serialize checkpoint preparation + commit per chain synchronously (zero `.await`s) so
    // concurrent receipt finalizers never race `prepare_epoch_checkpoint` -> `commit_signed_anchor_v2`
    // into `StoreError::Conflict` (`REC-004`, `REC-007`).
    let chain_lock = {
        let mut guard = anchor_state
            .lock()
            .map_err(|_| GapError::new(ErrorCode::Internal, "anchor state lock poisoned"))?;
        Arc::clone(
            guard
                .chain_locks
                .entry(chain_key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    };
    let _chain_guard = chain_lock
        .lock()
        .map_err(|_| GapError::new(ErrorCode::Internal, "anchor chain lock poisoned"))?;

    let should_checkpoint = {
        let guard = anchor_state
            .lock()
            .map_err(|_| GapError::new(ErrorCode::Internal, "anchor state lock poisoned"))?;
        let last_seq = guard
            .last_anchored_seq
            .get(&chain_key)
            .copied()
            .unwrap_or(0);
        guard.scheduler.is_due(&chain_key, now) || seq.saturating_sub(last_seq) >= 2
    };

    if should_checkpoint {
        for _attempt in 0..2 {
            let Some(prep) = sequencer
                .prepare_epoch_checkpoint(&chain, pseudonymous_chain_id)
                .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?
            else {
                break;
            };
            let anchor = AuditAnchorV2::sign(
                now,
                prep.chain_commitment,
                prep.chain_id,
                prep.epoch_merkle_root,
                prep.epoch_start_seq,
                prep.head_hash,
                prep.head_seq,
                key_id,
                signing_key,
            )?;
            let stored = StoredAnchorV2 {
                chain_key: prep.chain_key.clone(),
                chain_commitment: prep.chain_commitment,
                chain_id: anchor.chain_id.clone(),
                epoch_start_seq: prep.epoch_start_seq,
                head_seq: prep.head_seq,
                head_hash: prep.head_hash,
                epoch_merkle_root: prep.epoch_merkle_root,
                anchored_at: anchor.anchored_at,
                key_id: anchor.key_id.clone(),
                anchor_signature_b64: base64_encode(&anchor.signature),
            };
            match sequencer.commit_signed_anchor_v2(&stored) {
                Ok(()) => {
                    if let Ok(mut guard) = anchor_state.lock() {
                        guard.scheduler.record_anchored(chain_key.clone(), now);
                        guard.last_anchored_seq.insert(chain_key, prep.head_seq);
                    }
                    break;
                }
                Err(gap_store::error::StoreError::Conflict) => {
                    if let Ok(Some(inc)) = sequencer.inclusion_proof_for_seq(&chain, seq) {
                        if let Ok(mut guard) = anchor_state.lock() {
                            guard.scheduler.record_anchored(chain_key.clone(), now);
                            let entry = guard.last_anchored_seq.entry(chain_key).or_insert(0);
                            *entry = (*entry).max(inc.anchor.head_seq);
                        }
                        return stored_inclusion_to_anchor_proof(&inc).map(Some);
                    }
                    continue;
                }
                Err(e) => return Err(GapError::new(ErrorCode::Internal, e.to_string())),
            }
        }
    }

    let Some(inc) = sequencer
        .inclusion_proof_for_seq(&chain, seq)
        .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?
    else {
        return Ok(None);
    };

    stored_inclusion_to_anchor_proof(&inc).map(Some)
}

pub(super) fn finalize_async_receipt_from_record(
    sequencer: &NonBlockingAuditSequencer,
    anchor_state: &Mutex<AnchorTrackerState>,
    clock: &dyn Clock,
    secret_redactor: &gap_sec::vault::Redactor,
    tenant: &TenantId,
    mut spec: AsyncReceiptSpec,
    rec: &gap_store::audit::AuditRecord,
) -> Result<Value, GapError> {
    let chain = AuditChain::Tenant(tenant.scope());
    let comm = sequencer
        .ensure_chain_commitment(&chain)
        .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
    let anchor_proof = if spec.anchor_v2_enabled {
        match maybe_anchor_and_inclusion_proof_with(
            AnchorSequencerCtx {
                sequencer,
                anchor_state,
                clock,
            },
            tenant,
            rec.seq,
            &spec.signing_key,
            &spec.key_id,
            spec.pseudonymous_chain_id,
        ) {
            Ok(proof) => proof,
            Err(err) => {
                tracing::warn!(
                    seq = rec.seq,
                    error = %err,
                    "failed to attach AuditAnchorV2 proof to async receipt"
                );
                None
            }
        }
    } else {
        None
    };

    spec.subject_template.audit_chain_commitment = hex_encode(&comm);
    spec.subject_template.audit_seq = rec.seq;
    spec.subject_template.audit_prev_hash = hex_encode(&rec.prev_hash);
    spec.subject_template.audit_record_hash = hex_encode(&rec.hash);
    spec.subject_template.anchor_proof = anchor_proof;

    let now = clock.now_timestamp();
    let signed = sign_execution_receipt(
        UnsignedExecutionReceipt {
            id: None,
            issuer: spec.issuer,
            valid_from: now,
            credential_subject: spec.subject_template,
        },
        &spec.signing_key,
        &spec.verification_method,
        now,
        Some(secret_redactor),
    )?;
    let jcs = signed.to_json_string()?;
    serde_json::from_str(&jcs).map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
}

impl AuditSequencerHook for ServerAuditSequencerHook {
    fn ensure_chain_commitment(&self, tenant: &TenantId) -> Result<String, GapError> {
        let raw = self
            .sequencer
            .ensure_chain_commitment(&AuditChain::Tenant(tenant.scope()))
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(hex_encode(&raw))
    }

    fn append_standard_async(
        &self,
        tenant: &TenantId,
        actor_chain: Vec<String>,
        action: &str,
        resource: &str,
        decision: &str,
        details_json: &str,
        request_id: &str,
        plan_hash: &str,
        pending_anchor_uri: &str,
        task_id: Option<String>,
    ) -> Result<PendingReceipt, GapError> {
        let entry = AuditEntry {
            ts: self.clock.now_timestamp(),
            actor_chain,
            action: action.to_owned(),
            resource: resource.to_owned(),
            decision: decision.to_owned(),
            details_json: details_json.to_owned(),
        };
        let outcome = self
            .sequencer
            .append_standard_async(
                &AuditChain::Tenant(tenant.scope()),
                &entry,
                request_id,
                plan_hash,
                pending_anchor_uri,
                task_id.clone(),
            )
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;

        if let Ok(mut guard) = self.async_receipts.lock() {
            guard.insert_pending(
                (tenant.scope(), outcome.pending.receipt_id.clone()),
                outcome.completion,
            );
        }

        let effective_anchor_uri = if pending_anchor_uri.starts_with("gap://receipts/") {
            format!("gap://receipts/{}", outcome.pending.receipt_id)
        } else {
            outcome.pending.pending_anchor_uri
        };

        PendingReceipt::new_with_redactor(
            outcome.pending.receipt_id,
            outcome.pending.request_id,
            outcome.pending.plan_hash,
            effective_anchor_uri,
            task_id,
            &self.secret_redactor,
        )
    }

    fn register_async_receipt_spec(
        &self,
        tenant: &TenantId,
        receipt_id: &str,
        spec: AsyncReceiptSpec,
    ) {
        type AsyncReceiptWatchSender = tokio::sync::watch::Sender<Option<Result<Value, String>>>;
        type AsyncReceiptSpawnInfo = (
            ReceiptCompletionHandle,
            AsyncReceiptWatchSender,
            tokio::runtime::Handle,
        );
        type AsyncReceiptImmediateOutcome = (
            Result<gap_store::audit::AuditRecord, String>,
            AsyncReceiptWatchSender,
        );

        let key = (tenant.scope(), receipt_id.to_owned());
        let mut spawn_info: Option<AsyncReceiptSpawnInfo> = None;
        let mut immediate_outcome: Option<AsyncReceiptImmediateOutcome> = None;
        if let Ok(mut guard) = self.async_receipts.lock()
            && let Some(AsyncReceiptEntry::Pending {
                handle,
                spec: slot_spec,
                tx,
                spawned,
            }) = guard.entries.get_mut(&key)
        {
            match handle.try_take() {
                Some(Ok(rec)) => {
                    immediate_outcome = Some((Ok(rec), tx.clone()));
                }
                Some(Err(err)) => {
                    immediate_outcome = Some((Err(err.to_string()), tx.clone()));
                }
                None => {
                    *slot_spec = Some(Box::new(spec.clone()));
                    if !*spawned && let Ok(rt) = tokio::runtime::Handle::try_current() {
                        *spawned = true;
                        spawn_info = Some((handle.clone(), tx.clone(), rt));
                    }
                }
            }
        }

        if let Some((outcome, tx)) = immediate_outcome {
            match outcome {
                Ok(rec) => {
                    match finalize_async_receipt_from_record(
                        &self.sequencer,
                        &self.anchor_state,
                        &*self.clock,
                        &self.secret_redactor,
                        tenant,
                        spec,
                        &rec,
                    ) {
                        Ok(val) => {
                            if let Ok(mut guard) = self.async_receipts.lock() {
                                guard.mark_finalized(&key, val.clone());
                            }
                            let _ = tx.send(Some(Ok(val)));
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if let Ok(mut guard) = self.async_receipts.lock() {
                                guard.mark_failed(&key, msg.clone());
                            }
                            let _ = tx.send(Some(Err(msg)));
                        }
                    }
                }
                Err(msg) => {
                    if let Ok(mut guard) = self.async_receipts.lock() {
                        guard.mark_failed(&key, msg.clone());
                    }
                    let _ = tx.send(Some(Err(msg)));
                }
            }
            return;
        }

        if let Some((handle, tx, rt)) = spawn_info {
            let sequencer = Arc::clone(&self.sequencer);
            let anchor_state = Arc::clone(&self.anchor_state);
            let clock = Arc::clone(&self.clock);
            let secret_redactor = Arc::clone(&self.secret_redactor);
            let async_receipts = Arc::clone(&self.async_receipts);
            let tenant_owned = tenant.clone();
            rt.spawn(async move {
                match handle.await {
                    Ok(rec) => {
                        match finalize_async_receipt_from_record(
                            &sequencer,
                            &anchor_state,
                            &*clock,
                            &secret_redactor,
                            &tenant_owned,
                            spec,
                            &rec,
                        ) {
                            Ok(val) => {
                                if let Ok(mut guard) = async_receipts.lock() {
                                    guard.mark_finalized(&key, val.clone());
                                }
                                let _ = tx.send(Some(Ok(val)));
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                if let Ok(mut guard) = async_receipts.lock() {
                                    guard.mark_failed(&key, msg.clone());
                                }
                                let _ = tx.send(Some(Err(msg)));
                            }
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if let Ok(mut guard) = async_receipts.lock() {
                            guard.mark_failed(&key, msg.clone());
                        }
                        let _ = tx.send(Some(Err(msg)));
                    }
                }
            });
        }
    }

    fn get_async_receipt<'a>(
        &'a self,
        tenant: &'a TenantId,
        receipt_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Option<Value>>> {
        Box::pin(async move {
            let key = (tenant.scope(), receipt_id.to_owned());
            enum PendingWaitMode {
                Watch(tokio::sync::watch::Receiver<Option<Result<Value, String>>>),
                Direct {
                    handle: ReceiptCompletionHandle,
                    spec: Box<AsyncReceiptSpec>,
                    tx: tokio::sync::watch::Sender<Option<Result<Value, String>>>,
                },
            }

            let wait_mode = {
                let guard = self.async_receipts.lock().map_err(|_| {
                    GapError::new(ErrorCode::Internal, "async receipt cache lock poisoned")
                })?;
                match guard.entries.get(&key) {
                    Some(AsyncReceiptEntry::Finalized(val)) => return Ok(Some(val.clone())),
                    Some(AsyncReceiptEntry::Failed(msg)) => {
                        return Err(GapError::new(ErrorCode::Internal, msg.clone()));
                    }
                    Some(AsyncReceiptEntry::Pending {
                        handle,
                        spec,
                        tx,
                        spawned,
                    }) => {
                        let Some(spec_box) = spec.as_ref() else {
                            return Ok(None);
                        };
                        if *spawned {
                            Some(PendingWaitMode::Watch(tx.subscribe()))
                        } else {
                            Some(PendingWaitMode::Direct {
                                handle: handle.clone(),
                                spec: spec_box.clone(),
                                tx: tx.clone(),
                            })
                        }
                    }
                    None => None,
                }
            };

            let Some(mode) = wait_mode else {
                return Ok(None);
            };

            match mode {
                PendingWaitMode::Watch(mut rx) => {
                    match tokio::time::timeout(Duration::from_secs(1), rx.wait_for(|v| v.is_some()))
                        .await
                    {
                        Ok(Ok(guard)) => match guard.as_ref() {
                            Some(Ok(val)) => Ok(Some(val.clone())),
                            Some(Err(msg)) => Err(GapError::new(ErrorCode::Internal, msg.clone())),
                            None => Ok(None),
                        },
                        Ok(Err(_)) | Err(_) => {
                            if let Ok(guard) = self.async_receipts.lock() {
                                match guard.entries.get(&key) {
                                    Some(AsyncReceiptEntry::Finalized(val)) => {
                                        return Ok(Some(val.clone()));
                                    }
                                    Some(AsyncReceiptEntry::Failed(msg)) => {
                                        return Err(GapError::new(
                                            ErrorCode::Internal,
                                            msg.clone(),
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                            Ok(None)
                        }
                    }
                }
                PendingWaitMode::Direct { handle, spec, tx } => {
                    let rec = match tokio::time::timeout(Duration::from_secs(1), handle).await {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            if let Ok(mut guard) = self.async_receipts.lock() {
                                guard.mark_failed(&key, msg.clone());
                            }
                            let _ = tx.send(Some(Err(msg.clone())));
                            return Err(GapError::new(ErrorCode::Internal, msg));
                        }
                        Err(_) => {
                            if let Ok(guard) = self.async_receipts.lock() {
                                match guard.entries.get(&key) {
                                    Some(AsyncReceiptEntry::Finalized(val)) => {
                                        return Ok(Some(val.clone()));
                                    }
                                    Some(AsyncReceiptEntry::Failed(msg)) => {
                                        return Err(GapError::new(
                                            ErrorCode::Internal,
                                            msg.clone(),
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                            return Ok(None);
                        }
                    };
                    match finalize_async_receipt_from_record(
                        &self.sequencer,
                        &self.anchor_state,
                        &*self.clock,
                        &self.secret_redactor,
                        tenant,
                        *spec,
                        &rec,
                    ) {
                        Ok(val) => {
                            if let Ok(mut guard) = self.async_receipts.lock() {
                                guard.mark_finalized(&key, val.clone());
                            }
                            let _ = tx.send(Some(Ok(val.clone())));
                            Ok(Some(val))
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            if let Ok(mut guard) = self.async_receipts.lock() {
                                guard.mark_failed(&key, msg.clone());
                            }
                            let _ = tx.send(Some(Err(msg.clone())));
                            Err(GapError::new(ErrorCode::Internal, msg))
                        }
                    }
                }
            }
        })
    }

    fn append_sync_read_receipt(
        &self,
        tenant: &TenantId,
        actor_chain: Vec<String>,
        action: &str,
        resource: &str,
        decision: &str,
        details_json: &str,
    ) -> Result<AuditRecordMeta, GapError> {
        let chain = AuditChain::Tenant(tenant.scope());
        let entry = AuditEntry {
            ts: self.clock.now_timestamp(),
            actor_chain,
            action: action.to_owned(),
            resource: resource.to_owned(),
            decision: decision.to_owned(),
            details_json: details_json.to_owned(),
        };
        let rec = self
            .sequencer
            .append_sync_read_receipt_blocking(&chain, &entry)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        let comm = self
            .sequencer
            .ensure_chain_commitment(&chain)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(AuditRecordMeta {
            seq: rec.seq,
            prev_hash_hex: hex_encode(&rec.prev_hash),
            record_hash_hex: hex_encode(&rec.hash),
            chain_commitment_hex: hex_encode(&comm),
        })
    }

    fn append_privileged(
        &self,
        tenant: &TenantId,
        actor_chain: Vec<String>,
        action: &str,
        resource: &str,
        decision: &str,
        details_json: &str,
    ) -> Result<AuditRecordMeta, GapError> {
        let chain = AuditChain::Tenant(tenant.scope());
        let entry = AuditEntry {
            ts: self.clock.now_timestamp(),
            actor_chain,
            action: action.to_owned(),
            resource: resource.to_owned(),
            decision: decision.to_owned(),
            details_json: details_json.to_owned(),
        };
        let rec = self
            .sequencer
            .append_privileged(&chain, &entry)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        let comm = self
            .sequencer
            .ensure_chain_commitment(&chain)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(AuditRecordMeta {
            seq: rec.seq,
            prev_hash_hex: hex_encode(&rec.prev_hash),
            record_hash_hex: hex_encode(&rec.hash),
            chain_commitment_hex: hex_encode(&comm),
        })
    }

    fn maybe_anchor_and_inclusion_proof(
        &self,
        tenant: &TenantId,
        seq: u64,
        signing_key: &Ed25519SigningKey,
        key_id: &str,
        pseudonymous_chain_id: bool,
    ) -> Result<Option<AnchorProof>, GapError> {
        maybe_anchor_and_inclusion_proof_with(
            AnchorSequencerCtx {
                sequencer: &self.sequencer,
                anchor_state: &self.anchor_state,
                clock: &*self.clock,
            },
            tenant,
            seq,
            signing_key,
            key_id,
            pseudonymous_chain_id,
        )
    }
}

pub(super) fn stored_inclusion_to_anchor_proof(
    inc: &gap_store::audit::StoredAnchorInclusion,
) -> Result<AnchorProof, GapError> {
    let mut sig_bytes = [0_u8; 64];
    let decoded = gap_sec::crypto::base64_decode(&inc.anchor.anchor_signature_b64)?;
    if decoded.len() != 64 {
        return Err(GapError::new(
            ErrorCode::Internal,
            "stored anchor v2 signature length != 64",
        ));
    }
    sig_bytes.copy_from_slice(&decoded);
    let anchor = AuditAnchorV2 {
        anchored_at: inc.anchor.anchored_at,
        chain_commitment: inc.anchor.chain_commitment,
        chain_id: inc.anchor.chain_id.clone(),
        epoch_merkle_root: inc.anchor.epoch_merkle_root,
        epoch_start_seq: inc.anchor.epoch_start_seq,
        head_hash: inc.anchor.head_hash,
        head_seq: inc.anchor.head_seq,
        key_id: inc.anchor.key_id.clone(),
        signature: sig_bytes,
    };
    let inclusion = MerkleInclusionProof {
        leaf_index: inc.leaf_index,
        sibling_hashes: inc.sibling_hashes.iter().map(|h| hex_encode(h)).collect(),
    };
    Ok(AnchorProof {
        anchor_format: ANCHOR_V2_FORMAT.to_owned(),
        anchor,
        inclusion,
    })
}
