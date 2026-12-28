//! `gap-ngc-sdk::Connector` implementation for the lazy sandboxed LSP bridge (`L4`, `no_ml`,
//! `LSP-001`..`LSP-008`, `ADR-062`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use futures_util::stream;
use gap_core::config::LspBranchSpec;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
    HealthResponse, Limits, MetaSummary, MutateRequest, MutateResponse, MutationOutcome, OpKind,
    OperationDescriptor, PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk,
    ServingStatus, SideEffectHint, query_response,
};
use gap_sec::authn::crypto::{Ed25519VerifyingKey, blake3_hash};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::LSP_PROTOCOL_TAG;
use crate::edges::{edges_from_call_hierarchy, edges_from_references};
use crate::error::LspError;
use crate::manager::{LspManager, LspManagerConfig};
use crate::refactor::{
    EditOutcome, IdempotencyCache, TextEditItem, execute_guarded_edits, parse_workspace_edit,
    replace_symbol_body_edit,
};
use crate::security::{
    ApprovalReplayGuard, canonical_args_hash, spotlight_untrusted, verify_lsp_approval,
};

const MAX_IN_FLIGHT_DEFAULT: u32 = 16;
const DEFAULT_TIMEOUT_MS: u32 = 10_000;
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COMMITTED_APPROVAL_REQUESTS: usize = 1_024;

#[derive(Debug, Default)]
struct CommittedApprovalRequests {
    entries: HashMap<(String, String), (String, [u8; 32])>,
    order: VecDeque<(String, String)>,
}

/// GraphQL SDL schema advertised by [`LspConnector`] (`LSP-001`, `LSP-006`, `LSP-007`).
pub const LSP_SCHEMA_SDL: &str = r#"
enum LspHierarchyDirection { INCOMING OUTGOING SUPERTYPES SUBTYPES }

type LspLocation {
  path: String!
  line: Int!
  character: Int!
  endLine: Int
  endCharacter: Int
}

type LspHover {
  path: String!
  line: Int!
  character: Int!
  contents: String!
  spotlighted: Boolean!
}

type LspDiagnostic {
  path: String!
  line: Int!
  character: Int!
  severity: Int
  code: String
  source: String
  message: String!
  spotlighted: Boolean!
}

type LspEdge {
  fromNodeId: String!
  toNodeId: String!
  edgeType: String!
  sourceFile: String!
  sourceLine: Int!
  targetFile: String!
  targetLine: Int!
  resolution: String!
  confidence: Float!
}

type LspEditOutcome {
  dryRun: Boolean!
  applied: Boolean!
  replayed: Boolean!
  unifiedDiff: String!
  touchedFiles: [String!]!
  newHashes: JSON!
}

type Query {
  lsp_definition(path: String!, line: Int!, character: Int!, language: String): [LspLocation!]!
  lsp_references(path: String!, line: Int!, character: Int!, includeDeclaration: Boolean = false, language: String): JSON!
  lsp_hover(path: String!, line: Int!, character: Int!, language: String): LspHover
  lsp_call_hierarchy(path: String!, line: Int!, character: Int!, direction: String = "outgoing", language: String): JSON!
  lsp_type_hierarchy(path: String!, line: Int!, character: Int!, direction: String = "supertypes", language: String): JSON!
  lsp_diagnostics(path: String!, language: String): [LspDiagnostic!]!
}

type Mutation {
  lsp_rename_symbol(
    path: String!
    line: Int!
    character: Int!
    newName: String!
    expectedBlake3: JSON!
    dryRun: Boolean = true
    idempotencyKey: String
    language: String
  ): LspEditOutcome!

  lsp_apply_edit(
    edits: JSON!
    expectedHashes: JSON!
    dryRun: Boolean = true
    idempotencyKey: String
  ): LspEditOutcome!

  code_replace_symbol_body(
    path: String!
    startLine: Int!
    endLine: Int!
    newBody: String!
    expectedBlake3: String!
    dryRun: Boolean = true
    idempotencyKey: String
  ): LspEditOutcome!
}
"#;

/// Lazy sandboxed LSP bridge [`Connector`] (`L4`, `no_ml`, `LSP-001`..`LSP-008`).
pub struct LspConnector {
    manager: Arc<LspManager>,
    idempotency: IdempotencyCache,
    approval_replay: ApprovalReplayGuard,
    committed_approvals: Mutex<CommittedApprovalRequests>,
    description: ConnectorDescription,
    allow_writes: bool,
    require_approval_for_writes: bool,
    approval_verifying_key: Option<Ed25519VerifyingKey>,
    default_tenant: String,
    strict_tenant: bool,
}

impl LspConnector {
    /// Creates an [`LspConnector`] backed by an [`LspManager`].
    ///
    /// `allow_writes` defaults to `false` (`LSP-007`); `require_approval_for_writes` defaults to `true`.
    #[must_use]
    pub fn new(connector_id: impl Into<String>, manager: Arc<LspManager>) -> Self {
        let connector_id = connector_id.into();
        let spec_hash = gap_sec::authn::crypto::hex_encode(&blake3_hash(LSP_SCHEMA_SDL.as_bytes()));
        let description = build_description(connector_id, spec_hash);
        Self {
            manager,
            idempotency: IdempotencyCache::new(),
            approval_replay: ApprovalReplayGuard::new(),
            committed_approvals: Mutex::new(CommittedApprovalRequests::default()),
            description,
            allow_writes: false,
            require_approval_for_writes: true,
            approval_verifying_key: None,
            default_tenant: "default".to_owned(),
            strict_tenant: false,
        }
    }

    /// Convenience constructor for Wave 3 `server-wiring` building directly from [`LspBranchSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] if `spec.root_dir` cannot be canonicalized safely inside `base_dir`.
    pub fn from_branch_spec(
        connector_id: impl Into<String>,
        spec: &LspBranchSpec,
        base_dir: &Path,
    ) -> Result<Self, LspError> {
        let cfg = LspManagerConfig::from_branch_spec(spec, base_dir)?;
        let manager = Arc::new(LspManager::new(cfg));
        Ok(Self::new(connector_id, manager).with_allow_writes(spec.allow_writes))
    }

    /// Enables or disables write-capable refactoring mutations (`LSP-007`, default `false`).
    #[must_use]
    pub const fn with_allow_writes(mut self, allow_writes: bool) -> Self {
        self.allow_writes = allow_writes;
        self
    }

    /// Attaches the gateway Ed25519 verifying key used to validate `ApprovalProof` (`LSP-007`, `NGC-032`).
    #[must_use]
    pub fn with_approval_verifying_key(mut self, key: Ed25519VerifyingKey) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Configures whether non-`dry_run` write refactors require a valid Ed25519 `ApprovalProof`
    /// (default `true`, per `LSP-007`).
    #[must_use]
    pub const fn with_require_approval_for_writes(mut self, required: bool) -> Self {
        self.require_approval_for_writes = required;
        self
    }

    /// Sets the fallback tenant identifier used when `strict_tenant` is `false`.
    #[must_use]
    pub fn with_default_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.default_tenant = tenant.into();
        self
    }

    /// Rejects calls lacking an explicit non-empty `tenant_id` when `true` (`INV-09`).
    #[must_use]
    pub const fn with_strict_tenant(mut self, strict: bool) -> Self {
        self.strict_tenant = strict;
        self
    }

    /// Accesses the underlying [`LspManager`] (e.g., to spawn an idle reaper or inspect counts).
    #[must_use]
    pub const fn manager(&self) -> &Arc<LspManager> {
        &self.manager
    }

    /// Returns the static connector description.
    #[must_use]
    pub const fn description(&self) -> &ConnectorDescription {
        &self.description
    }

    fn resolve_tenant(&self, scope: &CallScope) -> NgcResult<String> {
        let trimmed = scope.tenant_id.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
        if self.strict_tenant {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "explicit tenant_id is required (INV-09)",
            ));
        }
        Ok(self.default_tenant.clone())
    }

    fn resolve_language(
        &self,
        args: &JsonMap<String, JsonValue>,
        path: &Path,
    ) -> NgcResult<String> {
        if let Some(explicit) = args.get("language").and_then(JsonValue::as_str)
            && !explicit.trim().is_empty()
        {
            return Ok(explicit.trim().to_ascii_lowercase());
        }
        self.manager.detect_language_for_path(path).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "cannot determine language for `{}`; pass `language` argument",
                    path.display()
                ),
            )
        })
    }

    async fn exec_query(
        &self,
        op: &str,
        args: &JsonMap<String, JsonValue>,
        tenant: &str,
        scope: &CallScope,
    ) -> Result<Vec<JsonMap<String, JsonValue>>, LspError> {
        let raw_path = required_str(args, "path")?;
        let canonical = self.manager.boundary().resolve_existing_file(raw_path)?;
        let rel_path = self.manager.boundary().relative_display(&canonical)?;
        let language =
            self.resolve_language(args, &canonical)
                .map_err(|e| LspError::InvalidArgument {
                    field: "language".to_owned(),
                    reason: e.message().to_owned(),
                })?;

        let client = self
            .manager
            .get_or_spawn(tenant, &language, scope.cancel.clone())
            .await?;
        let uri = client.sync_document(&canonical).await?;

        match op {
            "lsp_definition" => {
                let line = required_u32(args, "line")?;
                let character = required_u32(args, "character")?;
                let res = client
                    .request(
                        "textDocument/definition",
                        json!({
                            "textDocument": { "uri": uri },
                            "position": { "line": line, "character": character }
                        }),
                        scope.cancel.clone(),
                    )
                    .await?;
                Ok(normalize_locations(&res, self.manager.boundary())?
                    .into_iter()
                    .filter_map(|v| v.as_object().cloned())
                    .collect())
            }
            "lsp_references" => {
                let line = required_u32(args, "line")?;
                let character = required_u32(args, "character")?;
                let include_decl = args
                    .get("includeDeclaration")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let res = client
                    .request(
                        "textDocument/references",
                        json!({
                            "textDocument": { "uri": uri },
                            "position": { "line": line, "character": character },
                            "context": { "includeDeclaration": include_decl }
                        }),
                        scope.cancel.clone(),
                    )
                    .await?;
                let locations = normalize_locations(&res, self.manager.boundary())?;
                let edges = edges_from_references(&rel_path, line, character, &locations);
                let mut row = JsonMap::new();
                row.insert("locations".to_owned(), JsonValue::Array(locations));
                row.insert("edges".to_owned(), serde_json::to_value(edges)?);
                Ok(vec![row])
            }
            "lsp_hover" => {
                let line = required_u32(args, "line")?;
                let character = required_u32(args, "character")?;
                let res = client
                    .request(
                        "textDocument/hover",
                        json!({
                            "textDocument": { "uri": uri },
                            "position": { "line": line, "character": character }
                        }),
                        scope.cancel.clone(),
                    )
                    .await?;
                if res.is_null() {
                    return Ok(Vec::new());
                }
                let raw_text = extract_hover_text(&res);
                let spotlighted = spotlight_untrusted(&format!("lsp:{language}"), &raw_text);
                let mut row = JsonMap::new();
                row.insert("path".to_owned(), JsonValue::String(rel_path));
                row.insert("line".to_owned(), JsonValue::Number(line.into()));
                row.insert("character".to_owned(), JsonValue::Number(character.into()));
                row.insert("contents".to_owned(), JsonValue::String(spotlighted));
                row.insert("spotlighted".to_owned(), JsonValue::Bool(true));
                Ok(vec![row])
            }
            "lsp_call_hierarchy" => {
                let line = required_u32(args, "line")?;
                let character = required_u32(args, "character")?;
                let direction = args
                    .get("direction")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("outgoing")
                    .to_ascii_lowercase();
                if direction != "incoming" && direction != "outgoing" {
                    return Err(LspError::InvalidArgument {
                        field: "direction".to_owned(),
                        reason: "must be `incoming` or `outgoing`".to_owned(),
                    });
                }
                let prepared = client
                    .request(
                        "textDocument/prepareCallHierarchy",
                        json!({
                            "textDocument": { "uri": uri },
                            "position": { "line": line, "character": character }
                        }),
                        scope.cancel.clone(),
                    )
                    .await?;
                let Some(first_item) = prepared.as_array().and_then(|a| a.first()).cloned() else {
                    return Ok(vec![json_row(json!({ "items": [], "edges": [] }))]);
                };
                let method = if direction == "incoming" {
                    "callHierarchy/incomingCalls"
                } else {
                    "callHierarchy/outgoingCalls"
                };
                let res = client
                    .request(method, json!({ "item": first_item }), scope.cancel.clone())
                    .await?;
                let items =
                    normalize_call_hierarchy(&res, &direction, &language, self.manager.boundary())?;
                let edges =
                    edges_from_call_hierarchy(&rel_path, line, character, &direction, &items);
                let mut row = JsonMap::new();
                row.insert("direction".to_owned(), JsonValue::String(direction));
                row.insert("items".to_owned(), JsonValue::Array(items));
                row.insert("edges".to_owned(), serde_json::to_value(edges)?);
                Ok(vec![row])
            }
            "lsp_type_hierarchy" => {
                let line = required_u32(args, "line")?;
                let character = required_u32(args, "character")?;
                let direction = args
                    .get("direction")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("supertypes")
                    .to_ascii_lowercase();
                if direction != "supertypes" && direction != "subtypes" {
                    return Err(LspError::InvalidArgument {
                        field: "direction".to_owned(),
                        reason: "must be `supertypes` or `subtypes`".to_owned(),
                    });
                }
                let prepared = client
                    .request(
                        "textDocument/prepareTypeHierarchy",
                        json!({
                            "textDocument": { "uri": uri },
                            "position": { "line": line, "character": character }
                        }),
                        scope.cancel.clone(),
                    )
                    .await?;
                let Some(first_item) = prepared.as_array().and_then(|a| a.first()).cloned() else {
                    return Ok(vec![json_row(json!({ "items": [] }))]);
                };
                let method = if direction == "supertypes" {
                    "typeHierarchy/supertypes"
                } else {
                    "typeHierarchy/subtypes"
                };
                let res = client
                    .request(method, json!({ "item": first_item }), scope.cancel.clone())
                    .await?;
                let items = normalize_type_hierarchy(&res, &language, self.manager.boundary())?;
                let mut row = JsonMap::new();
                row.insert("direction".to_owned(), JsonValue::String(direction));
                row.insert("items".to_owned(), JsonValue::Array(items));
                Ok(vec![row])
            }
            "lsp_diagnostics" => {
                let raw_items = match client
                    .request(
                        "textDocument/diagnostic",
                        json!({ "textDocument": { "uri": uri } }),
                        scope.cancel.clone(),
                    )
                    .await
                {
                    Ok(val) => val
                        .get("items")
                        .and_then(JsonValue::as_array)
                        .cloned()
                        .unwrap_or_default(),
                    Err(LspError::RpcError { code: -32601, .. }) => {
                        client.cached_diagnostics(&rel_path)
                    }
                    Err(other) => return Err(other),
                };
                let mut rows = Vec::with_capacity(raw_items.len());
                for diag in raw_items {
                    rows.push(normalize_diagnostic(&rel_path, &language, &diag));
                }
                Ok(rows)
            }
            unknown => Err(LspError::InvalidArgument {
                field: "operation".to_owned(),
                reason: format!("unknown LSP query operation `{unknown}`"),
            }),
        }
    }

    async fn exec_mutate(
        &self,
        request: &MutateRequest,
        args: &JsonMap<String, JsonValue>,
        tenant: &str,
        scope: &CallScope,
    ) -> Result<EditOutcome, LspError> {
        let op = request.operation.as_str();
        let arg_dry_run = args.get("dryRun").and_then(JsonValue::as_bool);
        let dry_run = request.dry_run || arg_dry_run.unwrap_or(true);
        let idempotency_key = args
            .get("idempotencyKey")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                request
                    .ctx
                    .as_ref()
                    .map(|c| c.idempotency_key.as_str())
                    .filter(|s| !s.is_empty())
            });

        let mut approval_commit: Option<(&str, [u8; 32])> = None;
        if !dry_run {
            if !self.allow_writes {
                return Err(LspError::WritesDisabled {
                    operation: op.to_owned(),
                });
            }
            if self.require_approval_for_writes {
                let idem = idempotency_key.unwrap_or("");
                let normalized_args = normalize_integral_numbers(JsonValue::Object(args.clone()));
                let args_hash = canonical_args_hash(op, &normalized_args);
                let is_committed_replay =
                    self.is_committed_approval_request(tenant, idem, op, args_hash);
                let replay_guard = if is_committed_replay {
                    None
                } else {
                    Some(&self.approval_replay)
                };
                verify_lsp_approval(
                    self.approval_verifying_key.as_ref(),
                    request.approval.as_ref(),
                    tenant,
                    &self.description.connector_id,
                    op,
                    args_hash,
                    idem,
                    replay_guard,
                )?;
                if !is_committed_replay {
                    approval_commit = Some((idem, args_hash));
                }
            }
        }

        let outcome = match op {
            "lsp_rename_symbol" => {
                let raw_path = required_str(args, "path")?;
                let line = required_u32(args, "line")?;
                let character = required_u32(args, "character")?;
                let new_name = required_str(args, "newName")?;
                if new_name.trim().is_empty() {
                    return Err(LspError::InvalidArgument {
                        field: "newName".to_owned(),
                        reason: "must not be empty".to_owned(),
                    });
                }
                let canonical = self.manager.boundary().resolve_existing_file(raw_path)?;
                let rel_path = self.manager.boundary().relative_display(&canonical)?;
                let expected_hashes = parse_expected_blake3_arg(args, &rel_path)?;
                let language = self.resolve_language(args, &canonical).map_err(|e| {
                    LspError::InvalidArgument {
                        field: "language".to_owned(),
                        reason: e.message().to_owned(),
                    }
                })?;
                let client = self
                    .manager
                    .get_or_spawn(tenant, &language, scope.cancel.clone())
                    .await?;
                let uri = client.sync_document(&canonical).await?;
                let workspace_edit = client
                    .request(
                        "textDocument/rename",
                        json!({
                            "textDocument": { "uri": uri },
                            "position": { "line": line, "character": character },
                            "newName": new_name,
                        }),
                        scope.cancel.clone(),
                    )
                    .await?;
                let edits = parse_workspace_edit(&workspace_edit, self.manager.boundary())?;
                execute_guarded_edits(
                    self.manager.boundary(),
                    &self.idempotency,
                    tenant,
                    op,
                    &edits,
                    &expected_hashes,
                    dry_run,
                    idempotency_key,
                )?
            }
            "lsp_apply_edit" => {
                let edits_val = args.get("edits").ok_or_else(|| LspError::InvalidArgument {
                    field: "edits".to_owned(),
                    reason: "missing required `edits` argument".to_owned(),
                })?;
                let normalized_edits = normalize_integral_numbers(edits_val.clone());
                let edits: Vec<TextEditItem> =
                    serde_json::from_value(normalized_edits).map_err(|err| {
                        LspError::InvalidArgument {
                            field: "edits".to_owned(),
                            reason: err.to_string(),
                        }
                    })?;
                let expected_hashes = parse_hash_map_arg(args, "expectedHashes")?;
                execute_guarded_edits(
                    self.manager.boundary(),
                    &self.idempotency,
                    tenant,
                    op,
                    &edits,
                    &expected_hashes,
                    dry_run,
                    idempotency_key,
                )?
            }
            "code_replace_symbol_body" => {
                let raw_path = required_str(args, "path")?;
                let start_line = required_u32(args, "startLine")?;
                let end_line = required_u32(args, "endLine")?;
                let new_body = required_str(args, "newBody")?;
                let expected_blake3 = required_str(args, "expectedBlake3")?;
                let canonical = self.manager.boundary().resolve_existing_file(raw_path)?;
                let rel_path = self.manager.boundary().relative_display(&canonical)?;
                let content = std::fs::read_to_string(&canonical).map_err(|err| LspError::Io {
                    context: format!("read `{rel_path}`"),
                    source: err,
                })?;
                let edit =
                    replace_symbol_body_edit(&rel_path, &content, start_line, end_line, new_body)?;
                let mut expected_hashes = BTreeMap::new();
                expected_hashes.insert(rel_path, expected_blake3.to_owned());
                execute_guarded_edits(
                    self.manager.boundary(),
                    &self.idempotency,
                    tenant,
                    op,
                    &[edit],
                    &expected_hashes,
                    dry_run,
                    idempotency_key,
                )?
            }
            unknown => {
                return Err(LspError::InvalidArgument {
                    field: "operation".to_owned(),
                    reason: format!("unknown LSP mutate operation `{unknown}`"),
                });
            }
        };
        if outcome.applied
            && !outcome.replayed
            && let Some((idem, args_hash)) = approval_commit
        {
            self.record_committed_approval_request(tenant, idem, op, args_hash);
        }
        Ok(outcome)
    }

    fn is_committed_approval_request(
        &self,
        tenant: &str,
        idempotency_key: &str,
        operation: &str,
        args_hash: [u8; 32],
    ) -> bool {
        if idempotency_key.trim().is_empty() {
            return false;
        }
        let guard = self
            .committed_approvals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tenant.to_owned(), idempotency_key.to_owned());
        guard
            .entries
            .get(&key)
            .is_some_and(|(stored_op, stored_hash)| {
                stored_op == operation && *stored_hash == args_hash
            })
    }

    fn record_committed_approval_request(
        &self,
        tenant: &str,
        idempotency_key: &str,
        operation: &str,
        args_hash: [u8; 32],
    ) {
        if idempotency_key.trim().is_empty() {
            return;
        }
        let mut guard = self
            .committed_approvals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (tenant.to_owned(), idempotency_key.to_owned());
        if !guard.entries.contains_key(&key) {
            while guard.order.len() >= MAX_COMMITTED_APPROVAL_REQUESTS {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.entries.remove(&oldest);
                }
            }
            guard.order.push_back(key.clone());
        }
        guard.entries.insert(key, (operation.to_owned(), args_hash));
    }
}

impl Connector for LspConnector {
    async fn describe(
        &self,
        request: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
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
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "request cancelled",
            ));
        }
        let tenant = self.resolve_tenant(&scope)?;
        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map)
            .unwrap_or_default();
        let started = Instant::now();
        let rows = self
            .exec_query(&request.operation, &args, &tenant, &scope)
            .await
            .map_err(NgcErrorInfo::from)?;

        let rows_total = u64::try_from(rows.len()).unwrap_or(u64::MAX);
        let prost_rows: Vec<prost_types::Struct> =
            rows.iter().map(json_map_to_prost_struct).collect();
        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);

        let chunks = vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: prost_rows,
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
        Ok(Box::pin(stream::iter(chunks)))
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "request cancelled",
            ));
        }
        let tenant = self.resolve_tenant(&scope)?;
        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map)
            .unwrap_or_default();
        let outcome = self
            .exec_mutate(&request, &args, &tenant, &scope)
            .await
            .map_err(NgcErrorInfo::from)?;

        let result_map = match serde_json::to_value(&outcome) {
            Ok(JsonValue::Object(m)) => m,
            _ => JsonMap::new(),
        };
        let dry_run_report = if outcome.dry_run {
            Some(json_map_to_prost_struct(&result_map))
        } else {
            None
        };
        Ok(MutateResponse {
            result: Some(json_map_to_prost_struct(&result_map)),
            outcome: if outcome.dry_run {
                MutationOutcome::OutcomeDryRun as i32
            } else {
                MutationOutcome::OutcomeApplied as i32
            },
            was_replayed: outcome.replayed,
            compensation_token: String::new(),
            error: None,
            dry_run_report,
        })
    }

    async fn health(
        &self,
        _request: HealthRequest,
        _scope: CallScope,
    ) -> NgcResult<HealthResponse> {
        let mut details = JsonMap::new();
        details.insert(
            "protocolTag".to_owned(),
            JsonValue::String(LSP_PROTOCOL_TAG.to_owned()),
        );
        details.insert(
            "activeServers".to_owned(),
            JsonValue::Number(
                u64::try_from(self.manager.active_server_count())
                    .unwrap_or(0)
                    .into(),
            ),
        );
        details.insert("allowWrites".to_owned(), JsonValue::Bool(self.allow_writes));
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: Some(json_map_to_prost_struct(&details)),
        })
    }
}

fn required_str<'a>(args: &'a JsonMap<String, JsonValue>, key: &str) -> Result<&'a str, LspError> {
    args.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| LspError::InvalidArgument {
            field: key.to_owned(),
            reason: format!("missing required string argument `{key}`"),
        })
}

fn required_u32(args: &JsonMap<String, JsonValue>, key: &str) -> Result<u32, LspError> {
    let val = args.get(key).ok_or_else(|| LspError::InvalidArgument {
        field: key.to_owned(),
        reason: format!("missing required integer argument `{key}`"),
    })?;
    json_value_as_u32(val).ok_or_else(|| LspError::InvalidArgument {
        field: key.to_owned(),
        reason: format!("argument `{key}` must be a non-negative 32-bit integer"),
    })
}

fn json_value_as_u32(val: &JsonValue) -> Option<u32> {
    if let Some(u) = val.as_u64() {
        return u32::try_from(u).ok();
    }
    // `google.protobuf.Struct` encodes all JSON numbers as IEEE-754 f64.
    let f = val.as_f64()?;
    if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= f64::from(u32::MAX) {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        return Some(f as u32);
    }
    None
}

fn normalize_integral_numbers(val: JsonValue) -> JsonValue {
    match val {
        JsonValue::Number(ref n) => {
            if n.as_u64().is_some() || n.as_i64().is_some() {
                return val;
            }
            if let Some(f) = n.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && (0.0..=9_007_199_254_740_991.0).contains(&f)
            {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                return JsonValue::Number((f as u64).into());
            }
            val
        }
        JsonValue::Array(items) => {
            JsonValue::Array(items.into_iter().map(normalize_integral_numbers).collect())
        }
        JsonValue::Object(map) => JsonValue::Object(
            map.into_iter()
                .map(|(k, v)| (k, normalize_integral_numbers(v)))
                .collect(),
        ),
        other => other,
    }
}

fn parse_expected_blake3_arg(
    args: &JsonMap<String, JsonValue>,
    default_rel_path: &str,
) -> Result<BTreeMap<String, String>, LspError> {
    match args.get("expectedBlake3") {
        Some(JsonValue::String(hex)) => {
            let mut m = BTreeMap::new();
            m.insert(default_rel_path.to_owned(), hex.clone());
            Ok(m)
        }
        Some(JsonValue::Object(obj)) => {
            let mut m = BTreeMap::new();
            for (k, v) in obj {
                let hex = v.as_str().ok_or_else(|| LspError::InvalidArgument {
                    field: "expectedBlake3".to_owned(),
                    reason: format!("hash value for `{k}` must be a string"),
                })?;
                m.insert(k.clone(), hex.to_owned());
            }
            Ok(m)
        }
        _ => Err(LspError::InvalidArgument {
            field: "expectedBlake3".to_owned(),
            reason: "must be a 64-hex string or map of { path: blake3 }".to_owned(),
        }),
    }
}

fn parse_hash_map_arg(
    args: &JsonMap<String, JsonValue>,
    key: &str,
) -> Result<BTreeMap<String, String>, LspError> {
    let obj = args
        .get(key)
        .and_then(JsonValue::as_object)
        .ok_or_else(|| LspError::InvalidArgument {
            field: key.to_owned(),
            reason: format!("missing required object map `{key}`"),
        })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let hex = v.as_str().ok_or_else(|| LspError::InvalidArgument {
            field: key.to_owned(),
            reason: format!("hash value for `{k}` must be a string"),
        })?;
        out.insert(k.clone(), hex.to_owned());
    }
    Ok(out)
}

fn normalize_locations(
    res: &JsonValue,
    boundary: &crate::security::WorkspaceBoundary,
) -> Result<Vec<JsonValue>, LspError> {
    let items: Vec<&JsonValue> = if res.is_null() {
        Vec::new()
    } else if let Some(arr) = res.as_array() {
        arr.iter().collect()
    } else {
        vec![res]
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let uri = item
            .get("uri")
            .or_else(|| item.get("targetUri"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| LspError::MalformedFrame("LSP Location missing URI".to_owned()))?;
        let canonical = boundary.file_uri_to_confined_path(uri, false)?;
        let rel = boundary.relative_display(&canonical)?;
        let range = item
            .get("range")
            .or_else(|| item.get("targetSelectionRange"))
            .or_else(|| item.get("targetRange"));
        let start = range.and_then(|r| r.get("start"));
        let end = range.and_then(|r| r.get("end"));
        out.push(json!({
            "path": rel,
            "line": start.and_then(|s| s.get("line")).and_then(JsonValue::as_u64).unwrap_or(0),
            "character": start.and_then(|s| s.get("character")).and_then(JsonValue::as_u64).unwrap_or(0),
            "endLine": end.and_then(|e| e.get("line")).and_then(JsonValue::as_u64),
            "endCharacter": end.and_then(|e| e.get("character")).and_then(JsonValue::as_u64),
        }));
    }
    Ok(out)
}

fn normalize_call_hierarchy(
    res: &JsonValue,
    direction: &str,
    language: &str,
    boundary: &crate::security::WorkspaceBoundary,
) -> Result<Vec<JsonValue>, LspError> {
    let Some(arr) = res.as_array() else {
        return Ok(Vec::new());
    };
    let field = if direction == "incoming" {
        "from"
    } else {
        "to"
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(item) = entry.get(field) else {
            continue;
        };
        let Some(uri) = item.get("uri").and_then(JsonValue::as_str) else {
            continue;
        };
        let canonical = boundary.file_uri_to_confined_path(uri, false)?;
        let rel = boundary.relative_display(&canonical)?;
        let start = item
            .get("selectionRange")
            .or_else(|| item.get("range"))
            .and_then(|r| r.get("start"));
        let name = item.get("name").and_then(JsonValue::as_str).unwrap_or("");
        out.push(json!({
            "name": spotlight_untrusted(&format!("lsp:{language}"), name),
            "spotlighted": true,
            "kind": item.get("kind").and_then(JsonValue::as_u64).unwrap_or(0),
            "path": rel,
            "line": start.and_then(|s| s.get("line")).and_then(JsonValue::as_u64).unwrap_or(0),
            "character": start.and_then(|s| s.get("character")).and_then(JsonValue::as_u64).unwrap_or(0),
        }));
    }
    Ok(out)
}

fn normalize_type_hierarchy(
    res: &JsonValue,
    language: &str,
    boundary: &crate::security::WorkspaceBoundary,
) -> Result<Vec<JsonValue>, LspError> {
    let Some(arr) = res.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(uri) = item.get("uri").and_then(JsonValue::as_str) else {
            continue;
        };
        let canonical = boundary.file_uri_to_confined_path(uri, false)?;
        let rel = boundary.relative_display(&canonical)?;
        let start = item
            .get("selectionRange")
            .or_else(|| item.get("range"))
            .and_then(|r| r.get("start"));
        let name = item.get("name").and_then(JsonValue::as_str).unwrap_or("");
        out.push(json!({
            "name": spotlight_untrusted(&format!("lsp:{language}"), name),
            "spotlighted": true,
            "kind": item.get("kind").and_then(JsonValue::as_u64).unwrap_or(0),
            "path": rel,
            "line": start.and_then(|s| s.get("line")).and_then(JsonValue::as_u64).unwrap_or(0),
            "character": start.and_then(|s| s.get("character")).and_then(JsonValue::as_u64).unwrap_or(0),
        }));
    }
    Ok(out)
}

fn normalize_diagnostic(
    rel_path: &str,
    language: &str,
    diag: &JsonValue,
) -> JsonMap<String, JsonValue> {
    let start = diag.get("range").and_then(|r| r.get("start"));
    let raw_msg = diag
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let source = diag
        .get("source")
        .and_then(JsonValue::as_str)
        .unwrap_or(language);
    let mut row = JsonMap::new();
    row.insert("path".to_owned(), JsonValue::String(rel_path.to_owned()));
    row.insert(
        "line".to_owned(),
        start
            .and_then(|s| s.get("line"))
            .cloned()
            .unwrap_or_else(|| json!(0)),
    );
    row.insert(
        "character".to_owned(),
        start
            .and_then(|s| s.get("character"))
            .cloned()
            .unwrap_or_else(|| json!(0)),
    );
    if let Some(sev) = diag.get("severity") {
        row.insert("severity".to_owned(), sev.clone());
    }
    if let Some(code) = diag.get("code") {
        row.insert("code".to_owned(), code.clone());
    }
    row.insert("source".to_owned(), JsonValue::String(source.to_owned()));
    row.insert(
        "message".to_owned(),
        JsonValue::String(spotlight_untrusted(&format!("lsp:{language}"), raw_msg)),
    );
    row.insert("spotlighted".to_owned(), JsonValue::Bool(true));
    row
}

fn extract_hover_text(res: &JsonValue) -> String {
    match res.get("contents") {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Object(obj)) => obj
            .get("value")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_owned(),
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|item| match item {
                JsonValue::String(s) => Some(s.as_str()),
                JsonValue::Object(obj) => obj.get("value").and_then(JsonValue::as_str),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => String::new(),
    }
}

fn json_row(val: JsonValue) -> JsonMap<String, JsonValue> {
    match val {
        JsonValue::Object(m) => m,
        other => {
            let mut m = JsonMap::new();
            m.insert("value".to_owned(), other);
            m
        }
    }
}

fn build_description(connector_id: String, spec_hash: String) -> ConnectorDescription {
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
            native_traverse: false,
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
            max_in_flight: MAX_IN_FLIGHT_DEFAULT,
            max_page_size: 1_000,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }),
        schema_sdl: LSP_SCHEMA_SDL.to_owned(),
        operations: vec![
            query_op(
                "lsp_definition",
                "Resolve symbol definition location via LSP.",
            ),
            query_op(
                "lsp_references",
                "Resolve symbol references and Exact 1.0 edges via LSP.",
            ),
            query_op(
                "lsp_hover",
                "Fetch spotlighted hover documentation via LSP.",
            ),
            query_op(
                "lsp_call_hierarchy",
                "Fetch incoming/outgoing call hierarchy and Exact 1.0 edges.",
            ),
            query_op(
                "lsp_type_hierarchy",
                "Fetch supertypes/subtypes type hierarchy via LSP.",
            ),
            query_op(
                "lsp_diagnostics",
                "Fetch spotlighted diagnostics for a workspace file.",
            ),
            mutate_op(
                "lsp_rename_symbol",
                "Guarded symbolic rename with dry-run diff, blake3 CAS, and ApprovalProof.",
            ),
            mutate_op(
                "lsp_apply_edit",
                "Guarded workspace text edits with dry-run diff, blake3 CAS, and ApprovalProof.",
            ),
            mutate_op(
                "code_replace_symbol_body",
                "Guarded line-range symbol body replacement with dry-run diff and blake3 CAS.",
            ),
        ],
        meta: Some(MetaSummary {
            node_categories: vec!["Symbol".to_owned(), "File".to_owned()],
            edge_predicates: vec![
                "CALLS".to_owned(),
                "REFERENCES".to_owned(),
                "EXTENDS".to_owned(),
                "IMPLEMENTS".to_owned(),
            ],
            synopsis_hint: format!(
                "Lazy sandboxed LSP bridge (protocol tag `{LSP_PROTOCOL_TAG}`, LSP-001..LSP-008)."
            ),
        }),
        auth: None,
    }
}

fn query_op(name: &str, description: &str) -> OperationDescriptor {
    OperationDescriptor {
        name: name.to_owned(),
        kind: OpKind::Query as i32,
        description: description.to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 2,
        pagination: PaginationKind::PaginationNone as i32,
        key_fields: vec!["path".to_owned()],
        annotations: Default::default(),
    }
}

fn mutate_op(name: &str, description: &str) -> OperationDescriptor {
    OperationDescriptor {
        name: name.to_owned(),
        kind: OpKind::Mutation as i32,
        description: description.to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeReversible as i32,
        idempotent_hint: true,
        supports_dry_run: true,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 5,
        pagination: PaginationKind::PaginationNone as i32,
        key_fields: vec!["path".to_owned()],
        annotations: Default::default(),
    }
}
