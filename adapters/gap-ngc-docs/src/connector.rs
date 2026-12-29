//! `gap-ngc-sdk::Connector` implementation exposing unified GraphQL operations over vectorless
//! documents, Obsidian Second Brain vaults, 2-tier PDFs, and 2-tier Office files
//! (`DOC-001`..`DOC-012`, `ADR-063`, `INV-09`, `SEC-083`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use futures_util::stream;
use gap_core::artifact::ArtifactRef;
use gap_core::config::RetrievalMode;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::{TenantId, TenantScope};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    CallContext, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, Limits, MetaSummary, MutateRequest, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, PaginationKind, Protocol, QueryRequest,
    QueryResponse, RowSetChunk, ServingStatus, SideEffectHint, query_response,
};
use gap_store::{Caller, ContextStore};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use tokio::time::Instant;

use crate::DOCS_PROTOCOL_TAG;
use crate::indexer::{ARTIFACT_OUTPUT_SUBDIR, DocsIndexer, LOCALITY_LOCAL_ONLY};
use crate::libreoffice::LibreOfficeBridge;
use crate::obsidian::{
    apply_vault_append, apply_vault_create, apply_vault_toggle_task, apply_vault_update_section,
};
use crate::office::{
    DeckWriteSpec, WorkbookWriteSpec, read_spreadsheet, write_deck, write_workbook,
};
use crate::security::{
    atomic_write_sibling, blake3_hex, coerce_u32, error_with_gap_code, forbidden,
    is_hard_excluded_path, matches_any_glob, read_file_bounded, resolve_abs_existing_confined,
    resolve_existing_confined, resolve_write_target_confined, spotlight_text,
};
use crate::uno::LiveLibreOfficeClient;

const MAX_IN_FLIGHT: u32 = 32;
const DEFAULT_TIMEOUT_MS: u32 = 30_000;
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SEARCH_FIRST: u32 = 200;
const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;

/// Canonical mutation operations dispatched strictly via [`Connector::mutate`] (`DOC-006`, `ADR-015`).
pub const DOCS_MUTATION_OPERATIONS: &[&str] = &[
    "office_write_workbook",
    "office_write_deck",
    "office_live_apply",
    "vault_create_note",
    "vault_append_note",
    "vault_update_section",
    "vault_toggle_task",
];

fn is_mutation_op(op: &str) -> bool {
    DOCS_MUTATION_OPERATIONS.contains(&op)
}

struct IdempotencyCache {
    entries: HashMap<String, (String, MutateResponse)>,
    order: VecDeque<String>,
}

impl IdempotencyCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &str) -> Option<&(String, MutateResponse)> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: String, args_hash: String, resp: MutateResponse) {
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = (args_hash, resp);
            return;
        }
        while self.order.len() >= MAX_IDEMPOTENCY_ENTRIES {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, (args_hash, resp));
    }
}

/// Canonical operation list advertised by [`DocsConnector`].
pub const DOCS_OPERATIONS: &[&str] = &[
    "doc_outline",
    "doc_search",
    "doc_section",
    "doc_links",
    "vault_open_tasks",
    "vault_canvas_graph",
    "office_read_sheet",
    "office_convert",
    "office_recalculate",
    "office_live_status",
    "office_live_read",
    "office_live_apply",
    "office_write_workbook",
    "office_write_deck",
    "vault_create_note",
    "vault_append_note",
    "vault_update_section",
    "vault_toggle_task",
];

/// Unified GraphQL SDL exposed by `gap-ngc-docs` (`DOC-001`..`DOC-012`).
pub const DOCS_SCHEMA_SDL: &str = r#"
enum RetrievalMode { VECTORLESS HYBRID DENSE_ONLY }

type TextSpan {
  startLine: Int!
  endLine: Int!
  startByte: Int!
  endByte: Int!
}

type DocOutlineNode {
  nodeId: ID!
  parentId: ID
  depth: Int!
  kind: String!
  title: String!
  summary: String!
  path: String
  blake3: String
  locality: String!
  span: TextSpan
  childCount: Int!
  children: [ID!]!
}

type DocSearchHit {
  nodeId: ID!
  parentId: ID
  depth: Int!
  kind: String!
  title: String!
  summary: String!
  score: Float!
  bm25Score: Float!
  hierarchyScore: Float!
  graphScore: Float!
  denseScore: Float
  breadcrumb: [String!]!
  path: String
  blake3: String
  locality: String!
  span: TextSpan
}

type DocSectionResult {
  path: String!
  title: String!
  kind: String!
  text: String!
  blake3: String!
  locality: String!
  span: TextSpan
  metadata: JSON
}

type ResolvedLink {
  sourcePath: String!
  targetPath: String!
  subpath: String
  alias: String
  isEmbed: Boolean!
  line: Int!
}

type DocLinksResult {
  path: String!
  forwardLinks: [ResolvedLink!]!
  backlinks: [ResolvedLink!]!
  embeds: [ResolvedLink!]!
  tags: [String!]!
  locality: String!
}

type VaultTask {
  path: String!
  line: Int!
  checked: Boolean!
  text: String!
  tags: [String!]!
  blockId: String
}

type CanvasGraph {
  path: String!
  nodes: [JSON!]!
  edges: [JSON!]!
}

type SpreadsheetWorkbook {
  path: String!
  sheets: [JSON!]!
  locality: String!
}

type VaultMutationResult {
  path: String!
  changed: Boolean!
  dryRun: Boolean!
  diff: String!
  previousBlake3: String
  newBlake3: String!
}

type OfficeWriteResult {
  path: String!
  dryRun: Boolean!
  byteSize: Int!
  blake3: String!
  artifactRef: JSON
}

type Query {
  doc_outline(path: String, maxDepth: Int = 3): [DocOutlineNode!]!
  doc_search(query: String!, mode: RetrievalMode = VECTORLESS, kinds: [String!], first: Int = 20): [DocSearchHit!]!
  doc_section(path: String!, section: String): DocSectionResult
  doc_links(path: String!): DocLinksResult
  vault_open_tasks(path: String, tag: String): [VaultTask!]!
  vault_canvas_graph(path: String!): CanvasGraph
  office_read_sheet(path: String!, sheet: String, maxRows: Int, maxCols: Int): SpreadsheetWorkbook
  office_convert(path: String, artifactRef: JSON, targetFormat: String!): JSON!
  office_recalculate(path: String, artifactRef: JSON): JSON!
  office_live_status: JSON!
  office_live_read(docId: ID!, maxBlocks: Int = 256): JSON!
}

type Mutation {
  office_write_workbook(path: String!, spec: JSON!, dryRun: Boolean = false): OfficeWriteResult!
  office_write_deck(path: String!, spec: JSON!, dryRun: Boolean = false): OfficeWriteResult!
  office_live_apply(docId: ID!, ops: [JSON!]!, dryRun: Boolean = false, approvalProof: JSON): JSON!
  vault_create_note(path: String!, content: String!, dryRun: Boolean = false): VaultMutationResult!
  vault_append_note(path: String!, content: String!, expectedBlake3: String, dryRun: Boolean = false): VaultMutationResult!
  vault_update_section(path: String!, heading: String!, content: String!, expectedBlake3: String, dryRun: Boolean = false): VaultMutationResult!
  vault_toggle_task(path: String!, line: Int!, checked: Boolean, expectedBlake3: String, dryRun: Boolean = false): VaultMutationResult!
}
"#;

/// Optional Cedar/policy mutation guard invoked before any vault or Office write (`DOC-006`).
pub trait WritePermissionGuard: Send + Sync {
    /// Checks whether `caller` in `tenant` may execute mutating `operation` targeting `rel_path`.
    ///
    /// # Errors
    ///
    /// Return [`NgcErrorCode::PermissionDenied`] to fail closed.
    fn check_mutate(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        operation: &str,
        rel_path: &str,
    ) -> NgcResult<()>;
}

/// Default write guard delegating strictly to branch boolean flags (`allow_office_write`,
/// `allow_vault_write`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowFlagWriteGuard;

impl WritePermissionGuard for AllowFlagWriteGuard {
    fn check_mutate(
        &self,
        _tenant: &TenantScope,
        _caller: &Caller,
        _operation: &str,
        _rel_path: &str,
    ) -> NgcResult<()> {
        Ok(())
    }
}

/// Async [`Connector`] implementation for `BranchProtocol::Docs` (`Protocol::Custom`, `"docs"`).
pub struct DocsConnector<S: ContextStore> {
    indexer: Arc<DocsIndexer<S>>,
    libreoffice: Option<Arc<LibreOfficeBridge>>,
    uno_client: Option<Arc<LiveLibreOfficeClient>>,
    approval_verifying_key: Option<gap_sec::authn::crypto::Ed25519VerifyingKey>,
    approval_replay: Mutex<HashMap<String, VecDeque<String>>>,
    write_guard: Arc<dyn WritePermissionGuard>,
    idempotency_cache: Mutex<IdempotencyCache>,
    description: ConnectorDescription,
    strict_tenant: bool,
}

impl<S: ContextStore> DocsConnector<S> {
    /// Constructs a new [`DocsConnector`] backed by an initialized [`DocsIndexer`].
    #[must_use]
    pub fn new(connector_id: impl Into<String>, indexer: Arc<DocsIndexer<S>>) -> Self {
        let libreoffice = indexer
            .config()
            .libreoffice
            .clone()
            .map(|cfg| Arc::new(LibreOfficeBridge::new(cfg)));
        let spec_hash = blake3_hex(DOCS_SCHEMA_SDL.as_bytes());
        let description = build_description(connector_id.into(), spec_hash);
        Self {
            indexer,
            libreoffice,
            uno_client: None,
            approval_verifying_key: None,
            approval_replay: Mutex::new(HashMap::new()),
            write_guard: Arc::new(AllowFlagWriteGuard),
            idempotency_cache: Mutex::new(IdempotencyCache::new()),
            description,
            strict_tenant: false,
        }
    }

    /// Attaches an explicit [`LibreOfficeBridge`] instance (e.g. shared pool or mock test bridge).
    #[must_use]
    pub fn with_libreoffice(mut self, bridge: Arc<LibreOfficeBridge>) -> Self {
        self.libreoffice = Some(bridge);
        self
    }

    /// Attaches a live desktop [`LiveLibreOfficeClient`] (`DOC-013`..`DOC-015`, `ADR-065`).
    #[must_use]
    pub fn with_uno_client(mut self, client: Arc<LiveLibreOfficeClient>) -> Self {
        self.uno_client = Some(client);
        self
    }

    /// Attaches an Ed25519 verifying key requiring `gap-approval-v2` proofs for `office_live_apply` (`DOC-015`).
    #[must_use]
    pub fn with_approval_verifying_key(
        mut self,
        key: gap_sec::authn::crypto::Ed25519VerifyingKey,
    ) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Attaches a Cedar or policy [`WritePermissionGuard`] invoked on all mutations (`DOC-006`).
    #[must_use]
    pub fn with_write_guard(mut self, guard: Arc<dyn WritePermissionGuard>) -> Self {
        self.write_guard = guard;
        self
    }

    /// Requires explicit non-empty `tenant_id` and `principal.id` on every call when `true`.
    #[must_use]
    pub const fn with_strict_tenant(mut self, strict: bool) -> Self {
        self.strict_tenant = strict;
        self
    }

    /// Returns the canonical `Protocol::Custom` tag (`"docs"`, `DOC-001`).
    #[must_use]
    pub const fn protocol_tag(&self) -> &'static str {
        DOCS_PROTOCOL_TAG
    }

    /// Returns the static connector descriptor.
    #[must_use]
    pub const fn description(&self) -> &ConnectorDescription {
        &self.description
    }

    /// Borrows the underlying [`DocsIndexer`].
    #[must_use]
    pub const fn indexer(&self) -> &Arc<DocsIndexer<S>> {
        &self.indexer
    }
}

impl<S: ContextStore + 'static> Connector for DocsConnector<S> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        check_scope(&scope)?;
        if !request.known_spec_hash.is_empty()
            && request.known_spec_hash == self.description.spec_hash
        {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(self.description.clone()),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        check_scope(&scope)?;
        if !DOCS_OPERATIONS.contains(&request.operation.as_str()) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown docs operation `{}`", request.operation),
            ));
        }
        if is_mutation_op(&request.operation) {
            return Err(forbidden(format!(
                "mutating operation `{}` is forbidden on read-only Connector::query; use Connector::mutate (ADR-015)",
                request.operation
            )));
        }
        let (tenant, _caller) = resolve_tenant_and_caller(
            request.ctx.as_ref(),
            self.indexer.tenant(),
            self.indexer.writer(),
            self.strict_tenant,
        )?;
        // Enforce tenant match against single-tenant branch root (`INV-09`).
        if tenant.tenant() != self.indexer.tenant().tenant() {
            return Err(forbidden("tenant mismatch on docs branch"));
        }

        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map)
            .unwrap_or_default();
        let started = std::time::Instant::now();

        let rows = match request.operation.as_str() {
            "office_convert" => {
                let bridge = self.libreoffice.clone().ok_or_else(|| {
                    crate::security::unsupported_feature(
                        "LibreOffice Tier-2 bridge is not configured (soffice absent)",
                    )
                })?;
                let input_path = resolve_convert_input(
                    self.indexer.root_canonical(),
                    &args,
                    &self.indexer.config().denied_globs,
                    self.indexer.config().max_file_bytes,
                )?;
                let target_fmt = required_str(&args, "targetFormat")?;
                let out_dir = self.indexer.root_canonical().join(ARTIFACT_OUTPUT_SUBDIR);
                let aref = bridge
                    .convert(
                        &input_path,
                        target_fmt,
                        &out_dir,
                        self.indexer.config().trust_tier,
                    )
                    .await?;
                let val = serde_json::to_value(&aref).unwrap_or(JsonValue::Null);
                let mut m = JsonMap::new();
                m.insert("artifactRef".to_owned(), val);
                vec![json_map_to_prost_struct(&m)]
            }
            "office_recalculate" => {
                let bridge = self.libreoffice.clone().ok_or_else(|| {
                    crate::security::unsupported_feature(
                        "LibreOffice Tier-2 bridge is not configured (soffice absent)",
                    )
                })?;
                let input_path = resolve_convert_input(
                    self.indexer.root_canonical(),
                    &args,
                    &self.indexer.config().denied_globs,
                    self.indexer.config().max_file_bytes,
                )?;
                let out_dir = self.indexer.root_canonical().join(ARTIFACT_OUTPUT_SUBDIR);
                let aref = bridge
                    .recalculate(&input_path, &out_dir, self.indexer.config().trust_tier)
                    .await?;
                let val = serde_json::to_value(&aref).unwrap_or(JsonValue::Null);
                let mut m = JsonMap::new();
                m.insert("artifactRef".to_owned(), val);
                vec![json_map_to_prost_struct(&m)]
            }
            "office_live_status" => {
                let uno = self.uno_client.clone().ok_or_else(|| {
                    crate::security::unsupported_feature(
                        "live LibreOffice UNO bridge is not configured (set [branches.docs.uno_bridge], DOC-013)",
                    )
                })?;
                let val = uno.status().await?;
                let m = val.as_object().cloned().unwrap_or_default();
                vec![json_map_to_prost_struct(&m)]
            }
            "office_live_read" => {
                let uno = self.uno_client.clone().ok_or_else(|| {
                    crate::security::unsupported_feature(
                        "live LibreOffice UNO bridge is not configured (set [branches.docs.uno_bridge], DOC-013)",
                    )
                })?;
                let doc_id = required_str(&args, "docId")?;
                let max_blocks = args
                    .get("maxBlocks")
                    .and_then(JsonValue::as_u64)
                    .map_or(256_u32, |v| u32::try_from(v).unwrap_or(256));
                let val = uno
                    .read_document(
                        doc_id,
                        max_blocks,
                        self.indexer.config().spotlight_enabled,
                        self.indexer.config().trust_tier,
                    )
                    .await?;
                let m = val.as_object().cloned().unwrap_or_default();
                vec![json_map_to_prost_struct(&m)]
            }
            op => {
                let op_owned = op.to_owned();
                let indexer = Arc::clone(&self.indexer);
                let spotlight_on = indexer.config().spotlight_enabled;
                let trust_tier = indexer.config().trust_tier;
                let branch_id = indexer.config().branch_id.clone();
                tokio::task::spawn_blocking(move || {
                    exec_sync_op(
                        &op_owned,
                        &args,
                        indexer.as_ref(),
                        spotlight_on,
                        trust_tier,
                        &branch_id,
                    )
                })
                .await
                .map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("docs operation worker failed: {err}"),
                    )
                })??
            }
        };

        check_scope(&scope)?;
        let _ = self.protocol_tag();
        let rows_total = u64::try_from(rows.len()).unwrap_or(u64::MAX);
        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        let chunks = vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows,
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    next_cursor: String::new(),
                    truncated: false,
                    rows_total,
                    upstream_calls: 1,
                    latency_us,
                })),
            }),
        ];
        let boxed: BoxStream<QueryResponse> = Box::pin(stream::iter(chunks));
        Ok(boxed)
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        check_scope(&scope)?;
        if !DOCS_OPERATIONS.contains(&request.operation.as_str()) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown docs operation `{}`", request.operation),
            ));
        }
        if !is_mutation_op(&request.operation) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "read-only operation `{}` must be invoked via Connector::query, not Connector::mutate",
                    request.operation
                ),
            ));
        }
        let (tenant, caller) = resolve_tenant_and_caller(
            request.ctx.as_ref(),
            self.indexer.tenant(),
            self.indexer.writer(),
            self.strict_tenant,
        )?;
        // Enforce tenant match against single-tenant branch root (`INV-09`).
        if tenant.tenant() != self.indexer.tenant().tenant() {
            return Err(forbidden("tenant mismatch on docs branch"));
        }
        if let Some(ref proof) = request.approval
            && (proof.approval_id.trim().is_empty()
                || proof.decided_by.trim().is_empty()
                || proof.signature.trim().is_empty())
        {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "ApprovalProof must include non-empty approval_id, decided_by, and signature",
            ));
        }

        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map)
            .unwrap_or_default();
        let dry_run = request.dry_run || opt_bool(&args, "dryRun", false);
        let idem_key = request
            .ctx
            .as_ref()
            .map_or("", |c| c.idempotency_key.trim())
            .to_owned();
        let args_hash = canonical_args_digest(&args);
        let cache_key = (!dry_run && !idem_key.is_empty())
            .then(|| format!("{}\0{}\0{idem_key}", tenant.tenant(), request.operation));

        if let Some(ref key) = cache_key {
            let guard = self.idempotency_cache.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency cache lock poisoned")
            })?;
            if let Some((stored_hash, stored_resp)) = guard.get(key) {
                if stored_hash == &args_hash {
                    let mut replay = stored_resp.clone();
                    replay.was_replayed = true;
                    return Ok(replay);
                }
                return Err(error_with_gap_code(
                    NgcErrorCode::Conflict,
                    "GAP_IDEMPOTENCY_CONFLICT",
                    "idempotency_key reused with different mutation arguments",
                ));
            }
        }

        let result_struct = if request.operation == "office_live_apply" {
            let uno = self.uno_client.clone().ok_or_else(|| {
                crate::security::unsupported_feature(
                    "live LibreOffice UNO bridge is not configured (set [branches.docs.uno_bridge], DOC-013)",
                )
            })?;
            if !self.indexer.config().allow_office_write || !uno.allow_live_write() {
                return Err(forbidden(
                    "office_live_apply requires both allow_office_write = true and uno_bridge.allow_live_write = true (DOC-015)",
                ));
            }
            let doc_id = required_str(&args, "docId")?;
            let ops = args
                .get("ops")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    error_with_gap_code(
                        NgcErrorCode::InvalidArgument,
                        "GAP_VALIDATION_ERROR",
                        "office_live_apply requires non-empty `ops` array",
                    )
                })?;
            self.write_guard
                .check_mutate(&tenant, &caller, "office_live_apply", doc_id)?;
            if !dry_run && let Some(ref vk) = self.approval_verifying_key {
                crate::uno::verify_uno_approval_v2(
                    vk,
                    request.approval.as_ref(),
                    tenant.tenant().as_str(),
                    &self.description.connector_id,
                    "office_live_apply",
                    &args_hash,
                    &idem_key,
                    &self.approval_replay,
                )?;
            }
            let val = uno
                .apply_ops(
                    doc_id,
                    ops,
                    dry_run,
                    self.indexer.config().spotlight_enabled,
                    self.indexer.config().trust_tier,
                )
                .await?;
            let m = val.as_object().cloned().unwrap_or_default();
            json_map_to_prost_struct(&m)
        } else {
            let op_owned = request.operation.clone();
            let indexer = Arc::clone(&self.indexer);
            let write_guard = Arc::clone(&self.write_guard);
            let trust_tier = indexer.config().trust_tier;
            tokio::task::spawn_blocking(move || {
                exec_mutate_op(
                    &op_owned,
                    &args,
                    dry_run,
                    indexer.as_ref(),
                    write_guard.as_ref(),
                    &tenant,
                    &caller,
                    trust_tier,
                )
            })
            .await
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    format!("docs mutation worker failed: {err}"),
                )
            })??
        };

        let resp = MutateResponse {
            result: Some(result_struct.clone()),
            outcome: if dry_run {
                MutationOutcome::OutcomeDryRun as i32
            } else {
                MutationOutcome::OutcomeApplied as i32
            },
            was_replayed: false,
            compensation_token: String::new(),
            error: None,
            dry_run_report: dry_run.then_some(result_struct),
        };
        if let Some(key) = cache_key
            && let Ok(mut guard) = self.idempotency_cache.lock()
        {
            guard.insert(key, args_hash, resp.clone());
        }
        Ok(resp)
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        check_scope(&scope)?;
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            details: Default::default(),
        })
    }
}

fn exec_sync_op<S: ContextStore>(
    op: &str,
    args: &JsonMap<String, JsonValue>,
    indexer: &DocsIndexer<S>,
    spotlight_on: bool,
    trust_tier: gap_core::snapshot::TrustTier,
    branch_id: &str,
) -> NgcResult<Vec<prost_types::Struct>> {
    let wrap = |src: &str, text: &str| spotlight_text(src, trust_tier, text, spotlight_on);
    let cfg = indexer.config();

    match op {
        "doc_outline" => {
            let max_depth = opt_u32(args, "maxDepth", 3)? as usize;
            let path = args.get("path").and_then(JsonValue::as_str);
            if let Some(p) = path.filter(|s| !s.trim().is_empty()) {
                let norm = crate::security::ensure_safe_rel_path(p)?;
                if is_hard_excluded_path(&norm) || matches_any_glob(&cfg.denied_globs, &norm) {
                    return Ok(Vec::new());
                }
            }
            let entries = indexer.outline(path, max_depth);
            Ok(entries
                .into_iter()
                .map(|e| {
                    let src = format!(
                        "{branch_id}:{}",
                        e.metadata.get("file").map_or("", String::as_str)
                    );
                    let mut m = JsonMap::new();
                    m.insert("nodeId".to_owned(), JsonValue::String(e.node_id));
                    m.insert(
                        "parentId".to_owned(),
                        e.parent_id.map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert("depth".to_owned(), json!(e.depth));
                    m.insert("kind".to_owned(), JsonValue::String(e.kind));
                    m.insert("title".to_owned(), JsonValue::String(wrap(&src, &e.title)));
                    m.insert(
                        "summary".to_owned(),
                        JsonValue::String(wrap(&src, &e.summary)),
                    );
                    m.insert(
                        "path".to_owned(),
                        e.metadata
                            .get("file")
                            .cloned()
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert(
                        "blake3".to_owned(),
                        e.metadata
                            .get("blake3")
                            .cloned()
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert(
                        "locality".to_owned(),
                        JsonValue::String(
                            e.metadata
                                .get("locality")
                                .cloned()
                                .unwrap_or_else(|| LOCALITY_LOCAL_ONLY.to_owned()),
                        ),
                    );
                    m.insert("span".to_owned(), span_to_json(e.span));
                    m.insert("childCount".to_owned(), json!(e.child_count));
                    m.insert("children".to_owned(), json!(e.children));
                    json_map_to_prost_struct(&m)
                })
                .collect())
        }
        "doc_search" => {
            let query = required_str(args, "query")?;
            let mode = parse_mode(args.get("mode"), cfg.retrieval_mode)?;
            let first = opt_u32(args, "first", 20)?.clamp(1, MAX_SEARCH_FIRST) as usize;
            let kinds = parse_string_set(args.get("kinds"))?;
            let hits = indexer.search_docs(query, mode, kinds.as_ref(), None, first)?;
            Ok(hits
                .into_iter()
                .map(|h| {
                    let src = format!(
                        "{branch_id}:{}",
                        h.metadata.get("file").map_or("", String::as_str)
                    );
                    let mut m = JsonMap::new();
                    m.insert("nodeId".to_owned(), JsonValue::String(h.node_id));
                    m.insert(
                        "parentId".to_owned(),
                        h.parent_id.map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert("depth".to_owned(), json!(h.depth));
                    m.insert("kind".to_owned(), JsonValue::String(h.kind));
                    m.insert("title".to_owned(), JsonValue::String(wrap(&src, &h.title)));
                    m.insert(
                        "summary".to_owned(),
                        JsonValue::String(wrap(&src, &h.summary)),
                    );
                    m.insert("score".to_owned(), json!(h.score));
                    m.insert("bm25Score".to_owned(), json!(h.bm25_score));
                    m.insert("hierarchyScore".to_owned(), json!(h.hierarchy_score));
                    m.insert("graphScore".to_owned(), json!(h.graph_score));
                    m.insert(
                        "denseScore".to_owned(),
                        h.dense_score.map_or(JsonValue::Null, |v| json!(v)),
                    );
                    m.insert("breadcrumb".to_owned(), json!(h.breadcrumb));
                    m.insert(
                        "path".to_owned(),
                        h.metadata
                            .get("file")
                            .cloned()
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert(
                        "blake3".to_owned(),
                        h.metadata
                            .get("blake3")
                            .cloned()
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert(
                        "locality".to_owned(),
                        JsonValue::String(
                            h.metadata
                                .get("locality")
                                .cloned()
                                .unwrap_or_else(|| LOCALITY_LOCAL_ONLY.to_owned()),
                        ),
                    );
                    m.insert("span".to_owned(), span_to_json(h.span));
                    json_map_to_prost_struct(&m)
                })
                .collect())
        }
        "doc_section" => {
            let rel = crate::security::ensure_safe_rel_path(required_str(args, "path")?)?;
            if is_hard_excluded_path(&rel) || matches_any_glob(&cfg.denied_globs, &rel) {
                return Ok(Vec::new());
            }
            let section = args.get("section").and_then(JsonValue::as_str);
            let Some(payload) = indexer.get_section(&rel, section) else {
                return Ok(Vec::new());
            };
            let src = format!("{branch_id}:{}", payload.path);
            let mut meta_out = JsonMap::new();
            for (k, v) in payload.metadata {
                let wrapped = if k == "page_artifact_ref"
                    || k == "artifact_ref"
                    || k == "needs_ocr"
                    || k == "tier2_unavailable"
                    || k == "page_number"
                    || k == "slide_number"
                    || k == "text_density"
                    || k == "page_range"
                    || k == "row_count"
                    || k == "col_count"
                    || k == "truncated"
                    || k == "entry_count"
                    || k == "total_uncompressed_bytes"
                    || k == "contains_macros"
                {
                    v
                } else {
                    spotlight_value(&src, v, trust_tier, spotlight_on)
                };
                meta_out.insert(k, wrapped);
            }
            let mut m = JsonMap::new();
            m.insert("path".to_owned(), JsonValue::String(payload.path));
            m.insert(
                "title".to_owned(),
                JsonValue::String(wrap(&src, &payload.title)),
            );
            m.insert("kind".to_owned(), JsonValue::String(payload.kind));
            m.insert(
                "text".to_owned(),
                JsonValue::String(wrap(&src, &payload.text)),
            );
            m.insert("blake3".to_owned(), JsonValue::String(payload.blake3));
            m.insert("locality".to_owned(), JsonValue::String(payload.locality));
            m.insert(
                "span".to_owned(),
                payload.span.map_or(JsonValue::Null, |s| {
                    serde_json::to_value(s).unwrap_or(JsonValue::Null)
                }),
            );
            m.insert("metadata".to_owned(), JsonValue::Object(meta_out));
            Ok(vec![json_map_to_prost_struct(&m)])
        }
        "doc_links" => {
            let rel = crate::security::ensure_safe_rel_path(required_str(args, "path")?)?;
            if is_hard_excluded_path(&rel) || matches_any_glob(&cfg.denied_globs, &rel) {
                return Ok(Vec::new());
            }
            let Some(nb) = indexer.links_neighborhood(&rel) else {
                return Ok(Vec::new());
            };
            let mut m = JsonMap::new();
            m.insert("path".to_owned(), JsonValue::String(nb.path));
            m.insert(
                "forwardLinks".to_owned(),
                serde_json::to_value(&nb.forward_links).unwrap_or(JsonValue::Array(Vec::new())),
            );
            m.insert(
                "backlinks".to_owned(),
                serde_json::to_value(&nb.backlinks).unwrap_or(JsonValue::Array(Vec::new())),
            );
            m.insert(
                "embeds".to_owned(),
                serde_json::to_value(&nb.embeds).unwrap_or(JsonValue::Array(Vec::new())),
            );
            m.insert("tags".to_owned(), json!(nb.tags));
            m.insert("locality".to_owned(), JsonValue::String(nb.locality));
            Ok(vec![json_map_to_prost_struct(&m)])
        }
        "vault_open_tasks" => {
            let path = args.get("path").and_then(JsonValue::as_str);
            if let Some(p) = path.filter(|s| !s.trim().is_empty()) {
                let norm = crate::security::ensure_safe_rel_path(p)?;
                if is_hard_excluded_path(&norm) || matches_any_glob(&cfg.denied_globs, &norm) {
                    return Ok(Vec::new());
                }
            }
            let tag = args.get("tag").and_then(JsonValue::as_str);
            let tasks = indexer.open_tasks(path, tag);
            Ok(tasks
                .into_iter()
                .map(|t| {
                    let src = format!("{branch_id}:{}", t.path);
                    let mut m = JsonMap::new();
                    m.insert("path".to_owned(), JsonValue::String(t.path));
                    m.insert("line".to_owned(), json!(t.line));
                    m.insert("checked".to_owned(), JsonValue::Bool(t.checked));
                    m.insert("text".to_owned(), JsonValue::String(wrap(&src, &t.text)));
                    m.insert("tags".to_owned(), json!(t.tags));
                    m.insert(
                        "blockId".to_owned(),
                        t.block_id.map_or(JsonValue::Null, JsonValue::String),
                    );
                    json_map_to_prost_struct(&m)
                })
                .collect())
        }
        "vault_canvas_graph" => {
            let rel = crate::security::ensure_safe_rel_path(required_str(args, "path")?)?;
            if is_hard_excluded_path(&rel) || matches_any_glob(&cfg.denied_globs, &rel) {
                return Ok(Vec::new());
            }
            let Some(graph) = indexer.canvas_graph(&rel) else {
                return Ok(Vec::new());
            };
            let src = format!("{branch_id}:{}", graph.path);
            let nodes = graph
                .nodes
                .into_iter()
                .map(|mut n| {
                    if let Some(t) = n.text.take() {
                        n.text = Some(wrap(&src, &t));
                    }
                    serde_json::to_value(n).unwrap_or(JsonValue::Null)
                })
                .collect();
            let mut m = JsonMap::new();
            m.insert("path".to_owned(), JsonValue::String(graph.path));
            m.insert("nodes".to_owned(), JsonValue::Array(nodes));
            m.insert(
                "edges".to_owned(),
                serde_json::to_value(graph.edges).unwrap_or(JsonValue::Array(Vec::new())),
            );
            Ok(vec![json_map_to_prost_struct(&m)])
        }
        "office_read_sheet" => {
            let (rel, canonical) =
                resolve_existing_confined(indexer.root_canonical(), required_str(args, "path")?)?;
            if is_hard_excluded_path(&rel) || matches_any_glob(&cfg.denied_globs, &rel) {
                return Ok(Vec::new());
            }
            let bytes = read_file_bounded(&canonical, cfg.max_file_bytes)?;
            let mut opts = cfg.office_read_options();
            if let Some(v) = args.get("maxRows") {
                opts.max_rows = coerce_u32(v, "maxRows")? as usize;
            }
            if let Some(v) = args.get("maxCols") {
                opts.max_cols = coerce_u32(v, "maxCols")? as usize;
            }
            let sheet_filter = args.get("sheet").and_then(JsonValue::as_str);
            let wb = read_spreadsheet(&rel, &bytes, sheet_filter, &opts)?;
            let src = format!("{branch_id}:{rel}");
            let sheets_json = wb
                .sheets
                .into_iter()
                .map(|mut sh| {
                    for cell in &mut sh.cells {
                        if let JsonValue::String(ref s) = cell.value {
                            cell.value = JsonValue::String(wrap(&src, s));
                        }
                        if let Some(ref f) = cell.formula {
                            cell.formula = Some(wrap(&src, f));
                        }
                    }
                    serde_json::to_value(sh).unwrap_or(JsonValue::Null)
                })
                .collect();
            let mut m = JsonMap::new();
            m.insert("path".to_owned(), JsonValue::String(rel));
            m.insert("sheets".to_owned(), JsonValue::Array(sheets_json));
            m.insert(
                "locality".to_owned(),
                JsonValue::String(LOCALITY_LOCAL_ONLY.to_owned()),
            );
            Ok(vec![json_map_to_prost_struct(&m)])
        }
        other => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unknown docs query operation `{other}`"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_mutate_op<S: ContextStore>(
    op: &str,
    args: &JsonMap<String, JsonValue>,
    dry_run: bool,
    indexer: &DocsIndexer<S>,
    write_guard: &dyn WritePermissionGuard,
    tenant: &TenantScope,
    caller: &Caller,
    trust_tier: gap_core::snapshot::TrustTier,
) -> NgcResult<prost_types::Struct> {
    let cfg = indexer.config();
    match op {
        "office_write_workbook" => {
            let rel_raw = required_str(args, "path")?;
            let (rel, target) = resolve_write_target_confined(indexer.root_canonical(), rel_raw)?;
            write_guard.check_mutate(tenant, caller, op, &rel)?;
            if !cfg.allow_office_write {
                return Err(forbidden(
                    "office_write_workbook denied: allow_office_write is false (DOC-006)",
                ));
            }
            if matches_any_glob(&cfg.denied_globs, &rel) {
                return Err(forbidden("target path matches denied_globs"));
            }
            let spec_val = args.get("spec").cloned().ok_or_else(|| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_MISSING_ARGUMENT",
                    "missing required object argument `spec`",
                )
            })?;
            let spec: WorkbookWriteSpec =
                serde_json::from_value(crate::security::normalize_struct_integers(spec_val))
                    .map_err(|err| {
                        error_with_gap_code(
                            NgcErrorCode::InvalidArgument,
                            "GAP_VALIDATION_ERROR",
                            format!("invalid workbook write spec: {err}"),
                        )
                    })?;
            let bytes = write_workbook(
                &spec,
                indexer.root_canonical(),
                trust_tier,
                cfg.allow_office_write,
                cfg.max_file_bytes,
            )?;
            let digest = blake3_hex(&bytes);
            if !dry_run {
                atomic_write_sibling(&target, &bytes)?;
                let _ = indexer.reindex_single(&rel);
            }
            let aref = ArtifactRef {
                artifact_id: format!("xlsx-{}", &digest[..12]),
                uri: crate::security::path_to_file_uri(&target),
                mime_type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    .to_owned(),
                byte_size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                blake3_digest: digest.clone(),
                duration_ms: None,
                width: None,
                height: None,
                fps: None,
                ttl_secs: crate::misc::DEFAULT_ARTIFACT_TTL_SECS,
                trust_tier,
            };
            let mut m = JsonMap::new();
            m.insert("path".to_owned(), JsonValue::String(rel));
            m.insert("dryRun".to_owned(), JsonValue::Bool(dry_run));
            m.insert("byteSize".to_owned(), json!(bytes.len()));
            m.insert("blake3".to_owned(), JsonValue::String(digest));
            m.insert(
                "artifactRef".to_owned(),
                serde_json::to_value(aref).unwrap_or(JsonValue::Null),
            );
            Ok(json_map_to_prost_struct(&m))
        }
        "office_write_deck" => {
            let rel_raw = required_str(args, "path")?;
            let (rel, target) = resolve_write_target_confined(indexer.root_canonical(), rel_raw)?;
            write_guard.check_mutate(tenant, caller, op, &rel)?;
            if !cfg.allow_office_write {
                return Err(forbidden(
                    "office_write_deck denied: allow_office_write is false (DOC-006)",
                ));
            }
            if matches_any_glob(&cfg.denied_globs, &rel) {
                return Err(forbidden("target path matches denied_globs"));
            }
            let spec_val = args.get("spec").cloned().ok_or_else(|| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_MISSING_ARGUMENT",
                    "missing required object argument `spec`",
                )
            })?;
            let spec: DeckWriteSpec = serde_json::from_value(spec_val).map_err(|err| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("invalid deck write spec: {err}"),
                )
            })?;
            let bytes = write_deck(&spec, trust_tier, cfg.allow_office_write)?;
            let digest = blake3_hex(&bytes);
            if !dry_run {
                atomic_write_sibling(&target, &bytes)?;
                let _ = indexer.reindex_single(&rel);
            }
            let mime = if spec.format.eq_ignore_ascii_case("docx") {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            } else {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            };
            let aref = ArtifactRef {
                artifact_id: format!("deck-{}", &digest[..12]),
                uri: crate::security::path_to_file_uri(&target),
                mime_type: mime.to_owned(),
                byte_size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                blake3_digest: digest.clone(),
                duration_ms: None,
                width: None,
                height: None,
                fps: None,
                ttl_secs: crate::misc::DEFAULT_ARTIFACT_TTL_SECS,
                trust_tier,
            };
            let mut m = JsonMap::new();
            m.insert("path".to_owned(), JsonValue::String(rel));
            m.insert("dryRun".to_owned(), JsonValue::Bool(dry_run));
            m.insert("byteSize".to_owned(), json!(bytes.len()));
            m.insert("blake3".to_owned(), JsonValue::String(digest));
            m.insert(
                "artifactRef".to_owned(),
                serde_json::to_value(aref).unwrap_or(JsonValue::Null),
            );
            Ok(json_map_to_prost_struct(&m))
        }
        "vault_create_note" => {
            let rel_raw = required_str(args, "path")?;
            let (rel_canon, _) = resolve_write_target_confined(indexer.root_canonical(), rel_raw)?;
            write_guard.check_mutate(tenant, caller, op, &rel_canon)?;
            if !cfg.allow_vault_write {
                return Err(forbidden(
                    "vault_create_note denied: allow_vault_write is false",
                ));
            }
            let content = required_str(args, "content")?;
            let res = apply_vault_create(
                indexer.root_canonical(),
                &rel_canon,
                content,
                &cfg.denied_globs,
                &cfg.denied_tags,
                dry_run,
            )?;
            if res.changed && !dry_run {
                let _ = indexer.reindex_single(&res.path);
            }
            Ok(mutation_result_to_struct(res))
        }
        "vault_append_note" => {
            let rel_raw = required_str(args, "path")?;
            let (rel_canon, _) = resolve_write_target_confined(indexer.root_canonical(), rel_raw)?;
            write_guard.check_mutate(tenant, caller, op, &rel_canon)?;
            if !cfg.allow_vault_write {
                return Err(forbidden(
                    "vault_append_note denied: allow_vault_write is false",
                ));
            }
            let content = required_str(args, "content")?;
            let expected = args.get("expectedBlake3").and_then(JsonValue::as_str);
            let res = apply_vault_append(
                indexer.root_canonical(),
                &rel_canon,
                content,
                expected,
                cfg.max_file_bytes,
                &cfg.denied_globs,
                &cfg.denied_tags,
                dry_run,
            )?;
            if res.changed && !dry_run {
                let _ = indexer.reindex_single(&res.path);
            }
            Ok(mutation_result_to_struct(res))
        }
        "vault_update_section" => {
            let rel_raw = required_str(args, "path")?;
            let (rel_canon, _) = resolve_write_target_confined(indexer.root_canonical(), rel_raw)?;
            write_guard.check_mutate(tenant, caller, op, &rel_canon)?;
            if !cfg.allow_vault_write {
                return Err(forbidden(
                    "vault_update_section denied: allow_vault_write is false",
                ));
            }
            let heading = required_str(args, "heading")?;
            let content = args
                .get("content")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let expected = args.get("expectedBlake3").and_then(JsonValue::as_str);
            let res = apply_vault_update_section(
                indexer.root_canonical(),
                &rel_canon,
                heading,
                content,
                expected,
                cfg.max_file_bytes,
                &cfg.denied_globs,
                &cfg.denied_tags,
                dry_run,
            )?;
            if res.changed && !dry_run {
                let _ = indexer.reindex_single(&res.path);
            }
            Ok(mutation_result_to_struct(res))
        }
        "vault_toggle_task" => {
            let rel_raw = required_str(args, "path")?;
            let (rel_canon, _) = resolve_write_target_confined(indexer.root_canonical(), rel_raw)?;
            write_guard.check_mutate(tenant, caller, op, &rel_canon)?;
            if !cfg.allow_vault_write {
                return Err(forbidden(
                    "vault_toggle_task denied: allow_vault_write is false",
                ));
            }
            let line_val = args.get("line").ok_or_else(|| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_MISSING_ARGUMENT",
                    "missing required integer argument `line`",
                )
            })?;
            let line = coerce_u32(line_val, "line")? as usize;
            let checked = args.get("checked").and_then(JsonValue::as_bool);
            let expected = args.get("expectedBlake3").and_then(JsonValue::as_str);
            let res = apply_vault_toggle_task(
                indexer.root_canonical(),
                &rel_canon,
                line,
                checked,
                expected,
                cfg.max_file_bytes,
                &cfg.denied_globs,
                &cfg.denied_tags,
                dry_run,
            )?;
            if res.changed && !dry_run {
                let _ = indexer.reindex_single(&res.path);
            }
            Ok(mutation_result_to_struct(res))
        }
        other => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unknown docs mutation operation `{other}`"),
        )),
    }
}

fn canonicalize_json(val: JsonValue) -> JsonValue {
    match val {
        JsonValue::Object(map) => {
            let sorted: BTreeMap<String, JsonValue> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json(v)))
                .collect();
            let mut out = JsonMap::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(items) => {
            JsonValue::Array(items.into_iter().map(canonicalize_json).collect())
        }
        other => other,
    }
}

fn canonical_args_digest(args: &JsonMap<String, JsonValue>) -> String {
    let normalized = crate::security::normalize_struct_integers(JsonValue::Object(args.clone()));
    let canonical = canonicalize_json(normalized);
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    blake3_hex(&encoded)
}

fn resolve_convert_input(
    root_canonical: &std::path::Path,
    args: &JsonMap<String, JsonValue>,
    denied_globs: &[String],
    max_file_bytes: u64,
) -> NgcResult<PathBuf> {
    if let Some(rel_raw) = args.get("path").and_then(JsonValue::as_str) {
        let (rel, canonical) = resolve_existing_confined(root_canonical, rel_raw)?;
        if is_hard_excluded_path(&rel) || matches_any_glob(denied_globs, &rel) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                "document not found",
            ));
        }
        let _ = read_file_bounded(&canonical, max_file_bytes)?;
        return Ok(canonical);
    }
    if let Some(aref_val) = args.get("artifactRef") {
        let aref: ArtifactRef =
            serde_json::from_value(crate::security::normalize_struct_integers(aref_val.clone()))
                .map_err(|err| {
                    error_with_gap_code(
                        NgcErrorCode::InvalidArgument,
                        "GAP_VALIDATION_ERROR",
                        format!("invalid artifactRef: {err}"),
                    )
                })?;
        aref.validate().map_err(|err| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("unsafe artifactRef: {err}"),
            )
        })?;
        let url = url::Url::parse(&aref.uri).map_err(|_| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "artifactRef uri must be a valid file:/// URL",
            )
        })?;
        if url.scheme() != "file" {
            return Err(forbidden(
                "office_convert only accepts confined file:/// artifacts",
            ));
        }
        let path = url
            .to_file_path()
            .map_err(|()| forbidden("invalid file:/// path"))?;
        let (rel, canonical) = resolve_abs_existing_confined(root_canonical, &path)?;
        if is_hard_excluded_path(&rel) || matches_any_glob(denied_globs, &rel) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                "artifact not found",
            ));
        }
        let bytes = read_file_bounded(&canonical, max_file_bytes)?;
        if !blake3_hex(&bytes).eq_ignore_ascii_case(&aref.blake3_digest) {
            return Err(error_with_gap_code(
                NgcErrorCode::FailedPrecondition,
                "GAP_VALIDATION_ERROR",
                "artifactRef BLAKE3 digest mismatch",
            ));
        }
        return Ok(canonical);
    }
    Err(error_with_gap_code(
        NgcErrorCode::InvalidArgument,
        "GAP_MISSING_ARGUMENT",
        "must provide either `path` or `artifactRef`",
    ))
}

fn spotlight_value(
    src: &str,
    val: JsonValue,
    trust_tier: gap_core::snapshot::TrustTier,
    enabled: bool,
) -> JsonValue {
    match val {
        JsonValue::String(s) => JsonValue::String(spotlight_text(src, trust_tier, &s, enabled)),
        JsonValue::Array(items) => JsonValue::Array(
            items
                .into_iter()
                .map(|v| spotlight_value(src, v, trust_tier, enabled))
                .collect(),
        ),
        JsonValue::Object(map) => JsonValue::Object(
            map.into_iter()
                .map(|(k, v)| (k, spotlight_value(src, v, trust_tier, enabled)))
                .collect(),
        ),
        other => other,
    }
}

fn mutation_result_to_struct(res: crate::obsidian::VaultMutationResult) -> prost_types::Struct {
    let mut m = JsonMap::new();
    m.insert("path".to_owned(), JsonValue::String(res.path));
    m.insert("changed".to_owned(), JsonValue::Bool(res.changed));
    m.insert("dryRun".to_owned(), JsonValue::Bool(res.dry_run));
    m.insert("diff".to_owned(), JsonValue::String(res.diff));
    m.insert(
        "previousBlake3".to_owned(),
        res.previous_blake3
            .map_or(JsonValue::Null, JsonValue::String),
    );
    m.insert("newBlake3".to_owned(), JsonValue::String(res.new_blake3));
    json_map_to_prost_struct(&m)
}

fn span_to_json(span: Option<gap_index::TextSpan>) -> JsonValue {
    match span {
        Some(s) => json!({
            "startLine": s.start_line,
            "endLine": s.end_line,
            "startByte": s.start_byte,
            "endByte": s.end_byte,
        }),
        None => JsonValue::Null,
    }
}

fn required_str<'a>(args: &'a JsonMap<String, JsonValue>, key: &str) -> NgcResult<&'a str> {
    match args.get(key).and_then(JsonValue::as_str) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_MISSING_ARGUMENT",
            format!("missing required string argument `{key}`"),
        )),
    }
}

fn opt_u32(args: &JsonMap<String, JsonValue>, key: &str, default: u32) -> NgcResult<u32> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => coerce_u32(v, key),
    }
}

fn opt_bool(args: &JsonMap<String, JsonValue>, key: &str, default: bool) -> bool {
    args.get(key)
        .and_then(JsonValue::as_bool)
        .unwrap_or(default)
}

fn parse_mode(val: Option<&JsonValue>, default: RetrievalMode) -> NgcResult<RetrievalMode> {
    match val {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::String(s)) => match s.to_ascii_uppercase().as_str() {
            "VECTORLESS" => Ok(RetrievalMode::Vectorless),
            "HYBRID" => Ok(RetrievalMode::Hybrid),
            "DENSE_ONLY" | "DENSEONLY" => Ok(RetrievalMode::DenseOnly),
            _ => Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("unsupported retrieval mode `{s}`"),
            )),
        },
        Some(_) => Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "argument `mode` must be a string",
        )),
    }
}

fn parse_string_set(val: Option<&JsonValue>) -> NgcResult<Option<BTreeSet<String>>> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Array(arr)) => {
            let mut set = BTreeSet::new();
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    error_with_gap_code(
                        NgcErrorCode::InvalidArgument,
                        "GAP_VALIDATION_ERROR",
                        "entries in `kinds` must be strings",
                    )
                })?;
                if !s.is_empty() {
                    set.insert(s.to_owned());
                }
            }
            Ok(if set.is_empty() { None } else { Some(set) })
        }
        Some(_) => Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "argument `kinds` must be a string array",
        )),
    }
}

fn resolve_tenant_and_caller(
    ctx: Option<&CallContext>,
    default_tenant: &TenantScope,
    default_caller: &Caller,
    strict: bool,
) -> NgcResult<(TenantScope, Caller)> {
    let Some(ctx) = ctx else {
        if strict {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "strict mode requires CallContext with non-empty tenant_id and principal.id",
            ));
        }
        return Ok((default_tenant.clone(), default_caller.clone()));
    };
    let tenant = if ctx.tenant_id.trim().is_empty() {
        if strict {
            return Err(forbidden("strict mode requires non-empty tenant_id"));
        }
        default_tenant.clone()
    } else {
        let tid = TenantId::new(&ctx.tenant_id).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("invalid tenant_id: {err}"),
            )
        })?;
        TenantScope::new(tid)
    };
    let caller = match ctx.principal.as_ref() {
        Some(p) if !p.id.trim().is_empty() => {
            Caller::new(&p.id).with_groups(p.scopes.iter().cloned())
        }
        _ => {
            if strict {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unauthenticated,
                    "strict mode requires non-empty principal.id",
                ));
            }
            default_caller.clone()
        }
    };
    Ok((tenant, caller))
}

fn check_scope(scope: &CallScope) -> NgcResult<()> {
    if scope.cancel.is_cancelled() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::Cancelled,
            "request cancelled",
        ));
    }
    if Instant::now() >= scope.deadline {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "request deadline exceeded",
        ));
    }
    Ok(())
}

fn build_description(connector_id: String, spec_hash: String) -> ConnectorDescription {
    let mut ops = Vec::with_capacity(DOCS_OPERATIONS.len());
    for &name in DOCS_OPERATIONS {
        let is_mutation = is_mutation_op(name);
        let mut ann = std::collections::HashMap::new();
        ann.insert("gap.protocol".to_owned(), DOCS_PROTOCOL_TAG.to_owned());
        ops.push(OperationDescriptor {
            name: name.to_owned(),
            kind: if is_mutation {
                OpKind::Mutation as i32
            } else {
                OpKind::Query as i32
            },
            description: format!("gap-ngc-docs operation `{name}`"),
            input_schema: None,
            output_schema: None,
            side_effect_hint: if is_mutation {
                SideEffectHint::SeReversible as i32
            } else {
                SideEffectHint::SeNone as i32
            },
            idempotent_hint: !matches!(name, "vault_append_note"),
            supports_dry_run: is_mutation,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: PaginationKind::PaginationNone as i32,
            key_fields: vec!["path".to_owned()],
            annotations: ann,
        });
    }

    ConnectorDescription {
        connector_id,
        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Custom as i32,
        spec_hash,
        capabilities: Some(Capabilities {
            foreach_batch: false,
            predicate_ops: Vec::new(),
            order_by: false,
            pagination: PaginationKind::PaginationNone as i32,
            native_traverse: true,
            subscribe: false,
            tasks: false,
            dry_run: true,
            idempotency: true,
            sketch: false,
            explain: false,
            as_of: false,
        }),
        limits: Some(Limits {
            max_batch_size: 1,
            max_in_flight: MAX_IN_FLIGHT,
            max_page_size: MAX_SEARCH_FIRST,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }),
        schema_sdl: DOCS_SCHEMA_SDL.to_owned(),
        operations: ops,
        meta: Some(MetaSummary {
            node_categories: vec![
                "Document", "Heading", "Page", "Sheet", "Slide", "Block", "Callout", "Canvas",
                "Bookmark", "Workbook", "Deck", "Archive", "Artifact",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            edge_predicates: vec!["CONTAINS", "LINKS_TO", "EMBEDS"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            synopsis_hint:
                "Universal vectorless documents, Obsidian Second Brain, 2-tier PDF and 2-tier Office graph."
                    .to_owned(),
        }),
        auth: None,
    }
}
