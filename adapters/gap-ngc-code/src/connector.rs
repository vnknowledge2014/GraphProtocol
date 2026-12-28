//! `gap-ngc-sdk::Connector` implementation for native code and documentation graph traversal,
//! vectorless hierarchical outlines, structural search, and bounded symbol slicing
//! (`ING-060`..`ING-064`, `KGR-002`, `KGR-004`, `KGR-007`, `KGR-008`, `KGR-011`, `INV-12`, `INV-18`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

use futures_util::stream;
use gap_core::clock::Timestamp;
use gap_core::config::RetrievalMode;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::{TenantId, TenantScope};
use gap_index::{HierarchicalTreeIndex, MAX_TREE_DEPTH, StructuralQueryHooks, TextSpan};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, ngc_error_to_proto, prost_struct_to_json_map};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
    HealthResponse, Limits, MetaSummary, OpKind, OperationDescriptor, PaginationKind, Protocol,
    QueryRequest, QueryResponse, RowSetChunk, Selection, ServingStatus, SideEffectHint,
    query_response,
};
use gap_store::{
    Caller, ContextStore, Direction, Edge, EdgeType, Node, NodeId, TraverseQuery, TraverseResume,
    TraverseStrategy,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use tokio::time::Instant;

use crate::indexer::{CodeIndexer, SymbolCitation, ensure_confined_rel_path};
use crate::model::{CodeNgcError, EDGE_PREDICATES, NODE_CATEGORIES};

const MAX_TRAVERSE_DEPTH: u32 = gap_store::types::MAX_TRAVERSE_DEPTH;
const MIN_TRAVERSE_DEPTH: u32 = gap_store::types::MIN_TRAVERSE_DEPTH;
const MAX_TRAVERSE_FIRST: u32 = gap_store::types::MAX_TRAVERSE_FIRST;
const MIN_TRAVERSE_FIRST: u32 = gap_store::types::MIN_TRAVERSE_FIRST;
const MAX_VISITED_CAP: u32 = gap_store::types::MAX_VISITED_CAP;
const MIN_SEARCH_LIMIT: u32 = gap_store::types::MIN_SEARCH_LIMIT;
const MAX_SEARCH_LIMIT: u32 = gap_store::types::MAX_SEARCH_LIMIT;
const MAX_SLICE_TOKENS: u32 = 16_000;
const MAX_FOREACH_BATCH: u32 = 256;
const MAX_IN_FLIGHT: u32 = 64;
const DEFAULT_TIMEOUT_MS: u32 = 5_000;
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_GRAPH_BOOST: f32 = 0.25;

/// GraphQL SDL schema exposed by `gap-ngc-code` (`ING-060`..`ING-064`, `KGR-002`, `KGR-007`, `KGR-011`).
pub const CODE_GRAPH_SCHEMA_SDL: &str = r#"
enum TraverseDirection { OUTBOUND INBOUND BOTH }
enum CodeTraverseStrategy { BFS DFS SHORTEST WEIGHTED }
enum RetrievalMode { VECTORLESS HYBRID DENSE_ONLY }

type CodeProvenance {
  source: String!
  agent: String
}

type CodeEdge {
  id: ID!
  type: String!
  from: ID!
  to: ID!
  resolution: String!
  confidence: Float
}

type CodeNode {
  id: ID!
  type: String!
  label: String!
  summary: String
  props: JSON
  provenance: CodeProvenance
  validFrom: String!
  validTo: String
  scope: String!
  edges: [CodeEdge!]
}

type TextSpan {
  startLine: Int!
  endLine: Int!
  startByte: Int!
  endByte: Int!
}

type OutlineNode {
  nodeId: ID!
  parentId: ID
  depth: Int!
  kind: String!
  title: String!
  summary: String!
  signature: String
  span: TextSpan
  repoId: String
  path: String
  blake3: String
  childCount: Int!
  children: [ID!]!
}

type StructuralSearchHit {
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
  span: TextSpan
  repoId: String
  path: String
  blake3: String
}

type SymbolSlice {
  symbolId: ID!
  label: String!
  kind: String
  repoId: String
  path: String
  blake3: String
  signatureHash: String
  bodyHash: String
  summary: String
  span: TextSpan
  source: String
  callers: [CodeNode!]!
  callees: [CodeNode!]!
  truncated: Boolean!
}

type Query {
  code_traverse(
    from: ID!
    direction: TraverseDirection = OUTBOUND
    edgeTypes: [String!]
    maxDepth: Int = 2
    strategy: CodeTraverseStrategy = BFS
    first: Int = 100
    visitedCap: Int = 100000
    after: String
    asOf: String
    returnFields: [String!]
  ): [CodeNode!]!

  code_node(
    id: ID!
    asOf: String
    returnFields: [String!]
  ): [CodeNode!]!

  code_search(
    query: String!
    limit: Int = 20
    asOf: String
    returnFields: [String!]
  ): [CodeNode!]!

  code_callers(
    targetId: ID
    symbol: String
    edgeTypes: [String!]
    maxDepth: Int = 1
    first: Int = 100
    visitedCap: Int = 100000
    asOf: String
    returnFields: [String!]
  ): [CodeNode!]!

  code_outline(
    path: String
    maxDepth: Int = 3
    includeSignatures: Boolean = true
  ): [OutlineNode!]!

  code_search_structural(
    query: String!
    mode: RetrievalMode = VECTORLESS
    kinds: [String!]
    languages: [String!]
    first: Int = 20
  ): [StructuralSearchHit!]!

  code_symbol_slice(
    symbolId: ID!
    includeCallers: Boolean = true
    includeCallees: Boolean = true
    maxTokens: Int = 1200
  ): SymbolSlice
}
"#;

type CitationMap = BTreeMap<String, Arc<SymbolCitation>>;

/// Async [`Connector`] adapter over a [`ContextStore`] and [`HierarchicalTreeIndex`]
/// populated by [`crate::CodeIndexer`] (`ING-060`..`ING-064`, `KGR-002`, `KGR-007`).
pub struct CodeGraphConnector<S: ContextStore> {
    store: Arc<S>,
    default_tenant: TenantScope,
    default_caller: Caller,
    description: ConnectorDescription,
    strict_tenant: bool,
    tree_index: Arc<RwLock<Arc<HierarchicalTreeIndex>>>,
    citations: Arc<RwLock<Arc<CitationMap>>>,
    repo_id: Option<String>,
    repo_root: Option<PathBuf>,
    default_retrieval_mode: RetrievalMode,
}

impl<S: ContextStore> CodeGraphConnector<S> {
    /// Constructs a new [`CodeGraphConnector`] bound to a backing [`ContextStore`].
    #[must_use]
    pub fn new(
        connector_id: impl Into<String>,
        store: Arc<S>,
        default_tenant: TenantScope,
        default_caller: Caller,
    ) -> Self {
        let connector_id = connector_id.into();
        let spec_hash = blake3::hash(CODE_GRAPH_SCHEMA_SDL.as_bytes())
            .to_hex()
            .to_string();
        let description = build_description(connector_id, spec_hash);
        Self {
            store,
            default_tenant,
            default_caller,
            description,
            strict_tenant: false,
            tree_index: Arc::new(RwLock::new(Arc::new(HierarchicalTreeIndex::empty()))),
            citations: Arc::new(RwLock::new(Arc::new(BTreeMap::new()))),
            repo_id: None,
            repo_root: None,
            default_retrieval_mode: RetrievalMode::Vectorless,
        }
    }

    /// Constructs a [`CodeGraphConnector`] pre-attached to an indexed [`CodeIndexer`]'s store,
    /// [`HierarchicalTreeIndex`], citation metadata, and confined repository root.
    #[must_use]
    pub fn from_indexer(connector_id: impl Into<String>, indexer: &CodeIndexer<S>) -> Self {
        Self::new(
            connector_id,
            Arc::clone(indexer.store()),
            indexer.tenant().clone(),
            indexer.writer().clone(),
        )
        .with_tree_index(indexer.tree_index())
        .with_citations(indexer.citations())
        .with_repo_root(
            indexer.config().repo_id.clone(),
            indexer.config().root_dir.clone(),
        )
        .with_retrieval_mode(indexer.config().retrieval_mode)
    }

    /// Requires explicit non-empty `tenant_id` and `principal` on every query when `true`.
    #[must_use]
    pub const fn with_strict_tenant(mut self, strict: bool) -> Self {
        self.strict_tenant = strict;
        self
    }

    /// Attaches a built [`HierarchicalTreeIndex`] backing `code_outline` and `code_search_structural`.
    #[must_use]
    pub fn with_tree_index(self, tree: Arc<HierarchicalTreeIndex>) -> Self {
        if let Ok(mut guard) = self.tree_index.write() {
            *guard = tree;
        }
        self
    }

    /// Attaches verifiable citation metadata backing `KGR-011` fields on `code_symbol_slice`.
    #[must_use]
    pub fn with_citations(self, citations: Arc<BTreeMap<String, Arc<SymbolCitation>>>) -> Self {
        if let Ok(mut guard) = self.citations.write() {
            *guard = citations;
        }
        self
    }

    /// Sets the repository ID and root directory for bounded L2 source slicing (`KGR-007`, `KGR-008`).
    #[must_use]
    pub fn with_repo_root(
        mut self,
        repo_id: impl Into<String>,
        root_dir: impl Into<PathBuf>,
    ) -> Self {
        self.repo_id = Some(repo_id.into());
        self.repo_root = Some(root_dir.into());
        self
    }

    /// Sets the default retrieval mode when callers omit `mode` (`Vectorless` default, `KGR-002`).
    #[must_use]
    pub const fn with_retrieval_mode(mut self, mode: RetrievalMode) -> Self {
        self.default_retrieval_mode = mode;
        self
    }

    /// Atomically swaps in refreshed tree index and citation snapshots after incremental indexing.
    pub fn attach_indexer_state(
        &self,
        tree: Arc<HierarchicalTreeIndex>,
        citations: Arc<BTreeMap<String, Arc<SymbolCitation>>>,
    ) {
        if let Ok(mut guard) = self.tree_index.write() {
            *guard = tree;
        }
        if let Ok(mut guard) = self.citations.write() {
            *guard = citations;
        }
    }

    /// Returns the static connector descriptor.
    #[must_use]
    pub const fn description(&self) -> &ConnectorDescription {
        &self.description
    }

    fn snapshot_tree(&self) -> Arc<HierarchicalTreeIndex> {
        self.tree_index
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(HierarchicalTreeIndex::empty()))
    }

    fn snapshot_citations(&self) -> Arc<BTreeMap<String, Arc<SymbolCitation>>> {
        self.citations
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(BTreeMap::new()))
    }
}

impl<S: ContextStore + 'static> Connector for CodeGraphConnector<S> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        let description = &self.description;
        check_scope(&scope)?;
        if !request.known_spec_hash.is_empty() && request.known_spec_hash == description.spec_hash {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(description.clone()),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let store = Arc::clone(&self.store);
        let default_tenant = self.default_tenant.clone();
        let default_caller = self.default_caller.clone();
        let tree = self.snapshot_tree();
        let citations = self.snapshot_citations();
        let repo_id = self.repo_id.clone();
        let repo_root = self.repo_root.clone();
        let default_mode = self.default_retrieval_mode;

        check_scope(&scope)?;
        validate_operation_name(&request.operation)?;
        if request.foreach.len() > MAX_FOREACH_BATCH as usize {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "foreach batch size {} exceeds limit {MAX_FOREACH_BATCH}",
                    request.foreach.len()
                ),
            ));
        }

        let (tenant, caller) = resolve_tenant_and_caller(
            &request,
            &default_tenant,
            &default_caller,
            self.strict_tenant,
        )?;
        let req_as_of = if request.as_of.is_empty() {
            None
        } else {
            Some(parse_timestamp(&request.as_of)?)
        };
        let base_args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map)
            .unwrap_or_default();
        let selected_fields = selection_field_names(request.selection.as_ref());
        let page_limit = request.page.as_ref().map(|p| p.limit).filter(|&l| l > 0);
        let page_cursor = request
            .page
            .as_ref()
            .map(|p| p.cursor.clone())
            .filter(|c| !c.is_empty());
        let op_name = request.operation.clone();

        let started = std::time::Instant::now();
        if request.foreach.is_empty() {
            let outcome = tokio::task::spawn_blocking(move || {
                let exec = ExecContext {
                    store: store.as_ref(),
                    tree: tree.as_ref(),
                    citations: citations.as_ref(),
                    repo_id: repo_id.as_deref(),
                    repo_root: repo_root.as_deref(),
                    default_mode,
                };
                execute_single(
                    &exec,
                    &tenant,
                    &caller,
                    &op_name,
                    &base_args,
                    req_as_of,
                    page_limit,
                    page_cursor.as_deref(),
                    &selected_fields,
                )
            })
            .await
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    format!("code graph query worker failed: {err}"),
                )
            })??;

            check_scope(&scope)?;
            let rows_total = u64::try_from(outcome.rows.len()).unwrap_or(u64::MAX);
            let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
            let chunks = vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: outcome.rows,
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor: outcome.next_cursor,
                        truncated: outcome.truncated,
                        rows_total,
                        upstream_calls: 1,
                        latency_us,
                    })),
                }),
            ];
            let boxed: BoxStream<QueryResponse> = Box::pin(stream::iter(chunks));
            return Ok(boxed);
        }

        if page_cursor.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "shared `page.cursor` cannot be combined with `foreach`; supply per-item `after`",
            ));
        }

        let foreach_items: Vec<(u32, JsonMap<String, JsonValue>)> = request
            .foreach
            .iter()
            .map(|vs| {
                let item_map = vs
                    .values
                    .as_ref()
                    .map(prost_struct_to_json_map)
                    .unwrap_or_default();
                (vs.index, item_map)
            })
            .collect();

        let batch_chunks = tokio::task::spawn_blocking(move || {
            let exec = ExecContext {
                store: store.as_ref(),
                tree: tree.as_ref(),
                citations: citations.as_ref(),
                repo_id: repo_id.as_deref(),
                repo_root: repo_root.as_deref(),
                default_mode,
            };
            let mut rows_total = 0u64;
            let mut any_truncated = false;
            let mut results = Vec::with_capacity(foreach_items.len());
            for (index, item_vars) in foreach_items {
                let mut merged = base_args.clone();
                for (k, v) in item_vars {
                    merged.insert(k, v);
                }
                match execute_single(
                    &exec,
                    &tenant,
                    &caller,
                    &op_name,
                    &merged,
                    req_as_of,
                    page_limit,
                    None,
                    &selected_fields,
                ) {
                    Ok(out) => {
                        rows_total =
                            rows_total.saturating_add(u64::try_from(out.rows.len()).unwrap_or(0));
                        any_truncated |= out.truncated;
                        results.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: index,
                                rows: out.rows,
                                last_for_index: true,
                                error: None,
                            })),
                        }));
                    }
                    Err(err) => {
                        results.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: index,
                                rows: Vec::new(),
                                last_for_index: true,
                                error: Some(ngc_error_to_proto(&err)),
                            })),
                        }));
                    }
                }
            }
            (results, rows_total, any_truncated)
        })
        .await
        .map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("code graph foreach worker failed: {err}"),
            )
        })?;

        check_scope(&scope)?;
        let (mut responses, rows_total, truncated) = batch_chunks;
        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        responses.push(Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Complete(Complete {
                next_cursor: String::new(),
                truncated,
                rows_total,
                upstream_calls: 1,
                latency_us,
            })),
        }));
        let boxed: BoxStream<QueryResponse> = Box::pin(stream::iter(responses));
        Ok(boxed)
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

struct ExecContext<'a, S: ContextStore> {
    store: &'a S,
    tree: &'a HierarchicalTreeIndex,
    citations: &'a BTreeMap<String, Arc<SymbolCitation>>,
    repo_id: Option<&'a str>,
    repo_root: Option<&'a Path>,
    default_mode: RetrievalMode,
}

struct SingleQueryOutput {
    rows: Vec<prost_types::Struct>,
    next_cursor: String,
    truncated: bool,
}

#[allow(clippy::too_many_arguments)]
fn execute_single<S: ContextStore>(
    ctx: &ExecContext<'_, S>,
    tenant: &TenantScope,
    caller: &Caller,
    operation: &str,
    args: &JsonMap<String, JsonValue>,
    req_as_of: Option<Timestamp>,
    page_limit: Option<u32>,
    page_cursor: Option<&str>,
    selected_fields: &[String],
) -> NgcResult<SingleQueryOutput> {
    let as_of = match args.get("asOf").and_then(|v| v.as_str()) {
        Some(raw) if !raw.is_empty() => Some(parse_timestamp(raw)?),
        Some(_) => None,
        None => req_as_of,
    };
    let return_fields = resolve_return_fields(args, selected_fields)?;

    match operation {
        "code_traverse" => execute_traverse(
            ctx.store,
            tenant,
            caller,
            args,
            as_of,
            page_limit,
            page_cursor,
            return_fields.as_deref(),
        ),
        "code_node" => {
            let id_str = required_str(args, "id")?;
            let id = NodeId::new(id_str).map_err(CodeNgcError::from)?;
            let node = ctx
                .store
                .get_node(tenant, caller, &id, as_of)
                .map_err(CodeNgcError::from)?;
            let wants_edges = return_fields
                .as_ref()
                .is_none_or(|fields| fields.iter().any(|f| f == "edges"));
            let rows = match node {
                Some(n) => {
                    let incident_edges = if wants_edges {
                        let mut q = TraverseQuery::new(n.id.clone());
                        q.direction = Direction::Both;
                        q.max_depth = 1;
                        q.first = 100;
                        q.as_of = as_of;
                        ctx.store
                            .traverse(tenant, caller, &q)
                            .map(|r| {
                                r.edges
                                    .into_iter()
                                    .filter(|e| e.from == n.id || e.to == n.id)
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let refs: Vec<&Edge> = incident_edges.iter().collect();
                    vec![json_map_to_prost_struct(&project_node(
                        &n,
                        &refs,
                        return_fields.as_deref(),
                    ))]
                }
                None => Vec::new(),
            };
            Ok(SingleQueryOutput {
                rows,
                next_cursor: String::new(),
                truncated: false,
            })
        }
        "code_search" => {
            let query = required_str(args, "query")?;
            let limit = parse_bounded_u32(
                args.get("limit"),
                page_limit,
                20,
                MIN_SEARCH_LIMIT,
                MAX_SEARCH_LIMIT,
                "limit",
            )?;
            let nodes = ctx
                .store
                .search_nodes(tenant, caller, query, limit, as_of)
                .map_err(CodeNgcError::from)?;
            let wants_edges = return_fields
                .as_ref()
                .is_none_or(|fields| fields.iter().any(|f| f == "edges"));
            let rows = nodes
                .iter()
                .map(|n| {
                    let incident_edges = if wants_edges {
                        let mut q = TraverseQuery::new(n.id.clone());
                        q.direction = Direction::Both;
                        q.max_depth = 1;
                        q.first = 100;
                        q.as_of = as_of;
                        ctx.store
                            .traverse(tenant, caller, &q)
                            .map(|r| {
                                r.edges
                                    .into_iter()
                                    .filter(|e| e.from == n.id || e.to == n.id)
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let refs: Vec<&Edge> = incident_edges.iter().collect();
                    json_map_to_prost_struct(&project_node(n, &refs, return_fields.as_deref()))
                })
                .collect();
            Ok(SingleQueryOutput {
                rows,
                next_cursor: String::new(),
                truncated: false,
            })
        }
        "code_callers" => execute_callers(
            ctx.store,
            tenant,
            caller,
            args,
            as_of,
            page_limit,
            return_fields.as_deref(),
        ),
        "code_outline" => execute_outline(ctx, tenant, args),
        "code_search_structural" => execute_search_structural(ctx, tenant, args, page_limit),
        "code_symbol_slice" => execute_symbol_slice(ctx, tenant, caller, args, as_of),
        other => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unknown code-graph operation `{other}`"),
        )),
    }
}

fn execute_outline<S: ContextStore>(
    ctx: &ExecContext<'_, S>,
    tenant: &TenantScope,
    args: &JsonMap<String, JsonValue>,
) -> NgcResult<SingleQueryOutput> {
    let max_depth = parse_bounded_u32(
        args.get("maxDepth"),
        None,
        3,
        0,
        u32::try_from(MAX_TREE_DEPTH).unwrap_or(32),
        "maxDepth",
    )? as usize;
    let include_signatures = args
        .get("includeSignatures")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let root_id = match args.get("path").and_then(JsonValue::as_str) {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().trim_start_matches("./");
            ensure_confined_rel_path(trimmed)?;
            resolve_outline_root_id(ctx.tree, tenant, ctx.repo_id, trimmed)
        }
        _ => None,
    };
    if args
        .get("path")
        .and_then(JsonValue::as_str)
        .is_some_and(|p| !p.trim().is_empty())
        && root_id.is_none()
    {
        return Ok(SingleQueryOutput {
            rows: Vec::new(),
            next_cursor: String::new(),
            truncated: false,
        });
    }

    let entries = ctx
        .tree
        .outline(tenant, root_id.as_deref(), max_depth, include_signatures);
    let rows = entries
        .into_iter()
        .map(|entry| {
            let mut m = JsonMap::new();
            m.insert("nodeId".to_owned(), JsonValue::String(entry.node_id));
            m.insert(
                "parentId".to_owned(),
                entry.parent_id.map_or(JsonValue::Null, JsonValue::String),
            );
            m.insert("depth".to_owned(), json!(entry.depth));
            m.insert("kind".to_owned(), JsonValue::String(entry.kind));
            m.insert("title".to_owned(), JsonValue::String(entry.title));
            m.insert("summary".to_owned(), JsonValue::String(entry.summary));
            m.insert(
                "signature".to_owned(),
                entry.signature.map_or(JsonValue::Null, JsonValue::String),
            );
            m.insert("span".to_owned(), span_to_json(entry.span));
            m.insert(
                "repoId".to_owned(),
                entry
                    .metadata
                    .get("repo_id")
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            m.insert(
                "path".to_owned(),
                entry
                    .metadata
                    .get("path")
                    .or_else(|| entry.metadata.get("file"))
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            m.insert(
                "blake3".to_owned(),
                entry
                    .metadata
                    .get("blake3")
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            m.insert("childCount".to_owned(), json!(entry.child_count));
            m.insert("children".to_owned(), json!(entry.children));
            json_map_to_prost_struct(&m)
        })
        .collect();

    Ok(SingleQueryOutput {
        rows,
        next_cursor: String::new(),
        truncated: false,
    })
}

fn resolve_outline_root_id(
    tree: &HierarchicalTreeIndex,
    tenant: &TenantScope,
    repo_id: Option<&str>,
    rel_path: &str,
) -> Option<String> {
    if tree.get_node(tenant, rel_path).is_some() {
        return Some(rel_path.to_owned());
    }
    if let Some(rid) = repo_id {
        for cand in [
            format!("file::{rid}::{rel_path}"),
            format!("dir::{rid}::{rel_path}"),
            format!("repo::{rid}"),
        ] {
            if cand.ends_with(&format!("::{rel_path}")) && tree.get_node(tenant, &cand).is_some() {
                return Some(cand);
            }
        }
    }
    // Fall back to deterministic match by metadata["path"] inside caller's tenant.
    tree.outline(tenant, None, MAX_TREE_DEPTH, false)
        .into_iter()
        .find(|e| e.metadata.get("path").map(String::as_str) == Some(rel_path))
        .map(|e| e.node_id)
}

fn execute_search_structural<S: ContextStore>(
    ctx: &ExecContext<'_, S>,
    tenant: &TenantScope,
    args: &JsonMap<String, JsonValue>,
    page_limit: Option<u32>,
) -> NgcResult<SingleQueryOutput> {
    let query = required_str(args, "query")?;
    let mode = parse_retrieval_mode(args.get("mode"), ctx.default_mode)?;
    let first = parse_bounded_u32(
        args.get("first"),
        page_limit,
        20,
        MIN_SEARCH_LIMIT,
        MAX_SEARCH_LIMIT,
        "first",
    )? as usize;
    let kinds = parse_string_set_opt(args.get("kinds"), "kinds")?;
    let languages = parse_string_set_opt(args.get("languages"), "languages")?;

    let hooks = StructuralQueryHooks {
        dense_scores: None,
        extra_bm25_scores: None,
        allowed_kinds: kinds.as_ref(),
        allowed_languages: languages.as_ref(),
        visibility: None,
    };

    let hits = ctx
        .tree
        .search_structural(tenant, query, mode, hooks, DEFAULT_GRAPH_BOOST, first)
        .map_err(|err| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string()))?;

    let rows = hits
        .into_iter()
        .map(|h| {
            let mut m = JsonMap::new();
            m.insert("nodeId".to_owned(), JsonValue::String(h.node_id));
            m.insert(
                "parentId".to_owned(),
                h.parent_id.map_or(JsonValue::Null, JsonValue::String),
            );
            m.insert("depth".to_owned(), json!(h.depth));
            m.insert("kind".to_owned(), JsonValue::String(h.kind));
            m.insert("title".to_owned(), JsonValue::String(h.title));
            m.insert("summary".to_owned(), JsonValue::String(h.summary));
            m.insert("score".to_owned(), json!(h.score));
            m.insert("bm25Score".to_owned(), json!(h.bm25_score));
            m.insert("hierarchyScore".to_owned(), json!(h.hierarchy_score));
            m.insert("graphScore".to_owned(), json!(h.graph_score));
            m.insert(
                "denseScore".to_owned(),
                h.dense_score.map_or(JsonValue::Null, |d| json!(d)),
            );
            m.insert("breadcrumb".to_owned(), json!(h.breadcrumb));
            m.insert("span".to_owned(), span_to_json(h.span));
            m.insert(
                "repoId".to_owned(),
                h.metadata
                    .get("repo_id")
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            m.insert(
                "path".to_owned(),
                h.metadata
                    .get("path")
                    .or_else(|| h.metadata.get("file"))
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            m.insert(
                "blake3".to_owned(),
                h.metadata
                    .get("blake3")
                    .map_or(JsonValue::Null, |v| JsonValue::String(v.clone())),
            );
            json_map_to_prost_struct(&m)
        })
        .collect();

    Ok(SingleQueryOutput {
        rows,
        next_cursor: String::new(),
        truncated: false,
    })
}

fn execute_symbol_slice<S: ContextStore>(
    ctx: &ExecContext<'_, S>,
    tenant: &TenantScope,
    caller: &Caller,
    args: &JsonMap<String, JsonValue>,
    as_of: Option<Timestamp>,
) -> NgcResult<SingleQueryOutput> {
    let symbol_id_str = required_str(args, "symbolId")?;
    let symbol_id = NodeId::new(symbol_id_str).map_err(CodeNgcError::from)?;
    let include_callers = args
        .get("includeCallers")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let include_callees = args
        .get("includeCallees")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let max_tokens = parse_bounded_u32(
        args.get("maxTokens"),
        None,
        1_200,
        16,
        MAX_SLICE_TOKENS,
        "maxTokens",
    )?;

    let Some(node) = ctx
        .store
        .get_node(tenant, caller, &symbol_id, as_of)
        .map_err(CodeNgcError::from)?
    else {
        return Ok(SingleQueryOutput {
            rows: Vec::new(),
            next_cursor: String::new(),
            truncated: false,
        });
    };

    // Only expose citation metadata for nodes actually visible inside the caller's tenant (`INV-09`).
    let citation = ctx
        .tree
        .get_node(tenant, symbol_id_str)
        .and_then(|_| ctx.citations.get(symbol_id_str));
    let rel_path = citation
        .map(|c| c.path.as_str())
        .or_else(|| node.props.get("file").and_then(JsonValue::as_str));
    let repo_id = citation
        .map(|c| c.repo_id.as_str())
        .or_else(|| node.props.get("repo").and_then(JsonValue::as_str))
        .or(ctx.repo_id);

    // Budgeted L2 source excerpt (`KGR-007`, `KGR-008`, `GQL-022`: ~3.6 bytes per token).
    let max_bytes = (f64::from(max_tokens) * 3.6).floor() as usize;
    let mut truncated = false;
    let source = if let (Some(root), Some(rp)) = (ctx.repo_root, rel_path) {
        if ensure_confined_rel_path(rp).is_ok()
            && let Ok(canon_root) = fs::canonicalize(root)
            && let Ok(canon_file) = fs::canonicalize(canon_root.join(rp))
            && canon_file.starts_with(&canon_root)
            && let Ok(text) = fs::read_to_string(&canon_file)
        {
            let slice_text = if let Some(cit) = citation {
                text.get(cit.start_byte..cit.end_byte)
                    .unwrap_or_else(|| slice_lines(&text, cit.start_line, cit.end_line))
            } else if let Some(sl) = node.props.get("start_line").and_then(JsonValue::as_u64) {
                slice_lines(&text, sl as usize, sl.saturating_add(40) as usize)
            } else {
                text.as_str()
            };
            if slice_text.len() > max_bytes {
                truncated = true;
                Some(truncate_utf8(slice_text, max_bytes))
            } else {
                Some(slice_text.to_owned())
            }
        } else {
            None
        }
    } else {
        None
    };

    let call_edge_types = vec![
        EdgeType::new("CALLS").map_err(CodeNgcError::from)?,
        EdgeType::new("TESTS").map_err(CodeNgcError::from)?,
    ];
    let callers = if include_callers {
        let mut q = TraverseQuery::new(symbol_id.clone());
        q.direction = Direction::Inbound;
        q.edge_types = Some(call_edge_types.clone());
        q.max_depth = 1;
        q.first = 50;
        q.as_of = as_of;
        ctx.store
            .traverse(tenant, caller, &q)
            .map(|res| {
                res.nodes
                    .iter()
                    .filter(|n| n.id != symbol_id)
                    .map(|n| {
                        JsonValue::Object(project_node(
                            n,
                            &[],
                            Some(&["id".into(), "type".into(), "label".into(), "summary".into()]),
                        ))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let callees = if include_callees {
        let mut q = TraverseQuery::new(symbol_id.clone());
        q.direction = Direction::Outbound;
        q.edge_types = Some(call_edge_types);
        q.max_depth = 1;
        q.first = 50;
        q.as_of = as_of;
        ctx.store
            .traverse(tenant, caller, &q)
            .map(|res| {
                res.nodes
                    .iter()
                    .filter(|n| n.id != symbol_id)
                    .map(|n| {
                        JsonValue::Object(project_node(
                            n,
                            &[],
                            Some(&["id".into(), "type".into(), "label".into(), "summary".into()]),
                        ))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut row = JsonMap::new();
    row.insert(
        "symbolId".to_owned(),
        JsonValue::String(node.id.as_str().to_owned()),
    );
    row.insert("label".to_owned(), JsonValue::String(node.label));
    row.insert(
        "kind".to_owned(),
        node.props.get("kind").cloned().unwrap_or(JsonValue::Null),
    );
    row.insert(
        "repoId".to_owned(),
        repo_id.map_or(JsonValue::Null, |r| JsonValue::String(r.to_owned())),
    );
    row.insert(
        "path".to_owned(),
        rel_path.map_or(JsonValue::Null, |p| JsonValue::String(p.to_owned())),
    );
    row.insert(
        "blake3".to_owned(),
        citation.map_or(JsonValue::Null, |c| JsonValue::String(c.blake3.clone())),
    );
    row.insert(
        "signatureHash".to_owned(),
        citation.map_or(JsonValue::Null, |c| {
            JsonValue::String(c.signature_hash.clone())
        }),
    );
    row.insert(
        "bodyHash".to_owned(),
        citation.map_or(JsonValue::Null, |c| JsonValue::String(c.body_hash.clone())),
    );
    row.insert(
        "summary".to_owned(),
        node.summary.map_or(JsonValue::Null, JsonValue::String),
    );
    row.insert(
        "span".to_owned(),
        span_to_json(
            citation.map(|c| TextSpan::new(c.start_line, c.end_line, c.start_byte, c.end_byte)),
        ),
    );
    row.insert(
        "source".to_owned(),
        source.map_or(JsonValue::Null, JsonValue::String),
    );
    row.insert("callers".to_owned(), JsonValue::Array(callers));
    row.insert("callees".to_owned(), JsonValue::Array(callees));
    row.insert("truncated".to_owned(), JsonValue::Bool(truncated));

    Ok(SingleQueryOutput {
        rows: vec![json_map_to_prost_struct(&row)],
        next_cursor: String::new(),
        truncated,
    })
}

fn slice_lines(text: &str, start_line: usize, end_line: usize) -> &str {
    let start_idx = start_line.saturating_sub(1);
    let end_idx = end_line.max(start_line);
    let mut offset = 0usize;
    let mut byte_start = text.len();
    let mut byte_end = text.len();
    for (idx, chunk) in text.split_inclusive('\n').enumerate() {
        if idx == start_idx {
            byte_start = offset;
        }
        offset += chunk.len();
        if idx + 1 == end_idx {
            byte_end = offset;
            break;
        }
    }
    if byte_start > text.len() {
        byte_start = 0;
    }
    let clamped_end = byte_end.min(text.len()).max(byte_start);
    &text[byte_start..clamped_end]
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn span_to_json(span: Option<TextSpan>) -> JsonValue {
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

fn parse_retrieval_mode(
    arg_val: Option<&JsonValue>,
    default_mode: RetrievalMode,
) -> NgcResult<RetrievalMode> {
    match arg_val {
        None | Some(JsonValue::Null) => Ok(default_mode),
        Some(JsonValue::String(s)) => match s.to_ascii_uppercase().as_str() {
            "VECTORLESS" => Ok(RetrievalMode::Vectorless),
            "HYBRID" => Ok(RetrievalMode::Hybrid),
            "DENSE_ONLY" => Ok(RetrievalMode::DenseOnly),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unsupported retrieval mode `{s}`"),
            )),
        },
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument `mode` must be a string",
        )),
    }
}

fn parse_string_set_opt(
    arg_val: Option<&JsonValue>,
    field: &str,
) -> NgcResult<Option<BTreeSet<String>>> {
    match arg_val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Array(items)) => {
            let mut out = BTreeSet::new();
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("entries in `{field}` must be strings"),
                    )
                })?;
                if !s.is_empty() {
                    out.insert(s.to_owned());
                }
            }
            Ok((!out.is_empty()).then_some(out))
        }
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("argument `{field}` must be a string array"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_traverse<S: ContextStore>(
    store: &S,
    tenant: &TenantScope,
    caller: &Caller,
    args: &JsonMap<String, JsonValue>,
    as_of: Option<Timestamp>,
    page_limit: Option<u32>,
    page_cursor: Option<&str>,
    return_fields: Option<&[String]>,
) -> NgcResult<SingleQueryOutput> {
    let from_str = required_str(args, "from")?;
    let from = NodeId::new(from_str).map_err(CodeNgcError::from)?;

    let mut query = TraverseQuery::new(from);
    query.direction = parse_direction(args.get("direction"))?;
    query.strategy = parse_strategy(args.get("strategy"))?;
    query.edge_types = parse_edge_types(args.get("edgeTypes"))?;
    query.max_depth = parse_bounded_u32(
        args.get("maxDepth"),
        None,
        2,
        MIN_TRAVERSE_DEPTH,
        MAX_TRAVERSE_DEPTH,
        "maxDepth",
    )?;
    query.first = parse_bounded_u32(
        args.get("first"),
        page_limit,
        100,
        MIN_TRAVERSE_FIRST,
        MAX_TRAVERSE_FIRST,
        "first",
    )?;
    query.visited_cap = parse_optional_visited_cap(args.get("visitedCap"))?;
    query.as_of = as_of;
    query.after = match args.get("after").and_then(|v| v.as_str()).or(page_cursor) {
        Some(raw) if !raw.is_empty() => {
            let resume: TraverseResume = serde_json::from_str(raw).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid `after` cursor: {err}"),
                )
            })?;
            Some(resume)
        }
        _ => None,
    };

    let result = store
        .traverse(tenant, caller, &query)
        .map_err(CodeNgcError::from)?;
    let rows = result
        .nodes
        .iter()
        .map(|node| {
            let incident: Vec<&Edge> = result
                .edges
                .iter()
                .filter(|e| e.from == node.id || e.to == node.id)
                .collect();
            json_map_to_prost_struct(&project_node(node, &incident, return_fields))
        })
        .collect();
    let next_cursor = match result.resume {
        Some(resume) => serde_json::to_string(&resume).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("failed to serialize resume cursor: {err}"),
            )
        })?,
        None => String::new(),
    };

    Ok(SingleQueryOutput {
        rows,
        next_cursor,
        truncated: result.truncated,
    })
}

fn execute_callers<S: ContextStore>(
    store: &S,
    tenant: &TenantScope,
    caller: &Caller,
    args: &JsonMap<String, JsonValue>,
    as_of: Option<Timestamp>,
    page_limit: Option<u32>,
    return_fields: Option<&[String]>,
) -> NgcResult<SingleQueryOutput> {
    let target_ids: Vec<NodeId> = match args.get("targetId").and_then(|v| v.as_str()) {
        Some(raw) if !raw.is_empty() => vec![NodeId::new(raw).map_err(CodeNgcError::from)?],
        _ => {
            let symbol = required_str(args, "symbol")?;
            let found = store
                .search_nodes(tenant, caller, symbol, 5, as_of)
                .map_err(CodeNgcError::from)?;
            found
                .into_iter()
                .filter(|n| n.label == symbol || n.node_type.as_str() == "Symbol")
                .map(|n| n.id)
                .collect()
        }
    };

    if target_ids.is_empty() {
        return Ok(SingleQueryOutput {
            rows: Vec::new(),
            next_cursor: String::new(),
            truncated: false,
        });
    }

    let edge_types = match parse_edge_types(args.get("edgeTypes"))? {
        Some(ets) => Some(ets),
        None => Some(vec![
            EdgeType::new("CALLS").map_err(CodeNgcError::from)?,
            EdgeType::new("TESTS").map_err(CodeNgcError::from)?,
            EdgeType::new("DOCUMENTS").map_err(CodeNgcError::from)?,
            EdgeType::new("REFERENCES").map_err(CodeNgcError::from)?,
        ]),
    };
    let max_depth = parse_bounded_u32(
        args.get("maxDepth"),
        None,
        1,
        MIN_TRAVERSE_DEPTH,
        MAX_TRAVERSE_DEPTH,
        "maxDepth",
    )?;
    let first = parse_bounded_u32(
        args.get("first"),
        page_limit,
        100,
        MIN_TRAVERSE_FIRST,
        MAX_TRAVERSE_FIRST,
        "first",
    )?;
    let visited_cap = parse_optional_visited_cap(args.get("visitedCap"))?;

    let mut seen_nodes = BTreeSet::new();
    let mut rows = Vec::new();
    let mut truncated = false;

    for tid in &target_ids {
        let mut q = TraverseQuery::new(tid.clone());
        q.direction = Direction::Inbound;
        q.edge_types = edge_types.clone();
        q.max_depth = max_depth;
        q.strategy = TraverseStrategy::Bfs;
        q.as_of = as_of;
        q.first = first;
        q.visited_cap = visited_cap;

        let res = store
            .traverse(tenant, caller, &q)
            .map_err(CodeNgcError::from)?;
        truncated |= res.truncated;
        for node in &res.nodes {
            if &node.id != tid && seen_nodes.insert(node.id.as_str().to_owned()) {
                let incident: Vec<&Edge> = res
                    .edges
                    .iter()
                    .filter(|e| e.from == node.id || e.to == node.id)
                    .collect();
                rows.push(json_map_to_prost_struct(&project_node(
                    node,
                    &incident,
                    return_fields,
                )));
                if rows.len() >= first as usize {
                    break;
                }
            }
        }
        if rows.len() >= first as usize {
            break;
        }
    }

    Ok(SingleQueryOutput {
        rows,
        next_cursor: String::new(),
        truncated,
    })
}

fn project_node(
    node: &Node,
    incident_edges: &[&Edge],
    return_fields: Option<&[String]>,
) -> JsonMap<String, JsonValue> {
    let mut full = JsonMap::new();
    full.insert(
        String::from("id"),
        JsonValue::String(node.id.as_str().to_owned()),
    );
    full.insert(
        String::from("type"),
        JsonValue::String(node.node_type.as_str().to_owned()),
    );
    full.insert(String::from("label"), JsonValue::String(node.label.clone()));
    full.insert(
        String::from("summary"),
        node.summary
            .as_ref()
            .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
    );
    full.insert(String::from("props"), JsonValue::Object(node.props.clone()));
    full.insert(
        String::from("provenance"),
        json!({
            "source": node.provenance.source,
            "agent": node.provenance.agent,
        }),
    );
    full.insert(
        String::from("validFrom"),
        JsonValue::String(node.valid_from.to_string()),
    );
    full.insert(
        String::from("validTo"),
        node.valid_to
            .map_or(JsonValue::Null, |t| JsonValue::String(t.to_string())),
    );
    full.insert(
        String::from("scope"),
        JsonValue::String(node.scope.as_str().to_owned()),
    );

    let wants_edges = return_fields.is_none_or(|fields| fields.iter().any(|f| f == "edges"));
    if wants_edges && !incident_edges.is_empty() {
        let edges_json: Vec<JsonValue> = incident_edges
            .iter()
            .map(|e| {
                json!({
                    "id": e.id.as_str(),
                    "type": e.edge_type.as_str(),
                    "from": e.from.as_str(),
                    "to": e.to.as_str(),
                    "resolution": e.resolution.as_str(),
                    "confidence": e.confidence,
                })
            })
            .collect();
        full.insert(String::from("edges"), JsonValue::Array(edges_json));
    }

    match return_fields {
        Some(fields) if !fields.is_empty() => {
            let mut sliced = JsonMap::with_capacity(fields.len());
            for key in fields {
                if let Some(val) = full.remove(key) {
                    sliced.insert(key.clone(), val);
                }
            }
            sliced
        }
        _ => full,
    }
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

fn validate_operation_name(op: &str) -> NgcResult<()> {
    match op {
        "code_traverse"
        | "code_node"
        | "code_search"
        | "code_callers"
        | "code_outline"
        | "code_search_structural"
        | "code_symbol_slice" => Ok(()),
        _ => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unknown code-graph operation `{op}`"),
        )),
    }
}

fn resolve_tenant_and_caller(
    request: &QueryRequest,
    default_tenant: &TenantScope,
    default_caller: &Caller,
    strict: bool,
) -> NgcResult<(TenantScope, Caller)> {
    let Some(ctx) = request.ctx.as_ref() else {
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
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "strict mode requires non-empty tenant_id",
            ));
        }
        default_tenant.clone()
    } else {
        let tid = TenantId::new(&ctx.tenant_id).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("invalid tenant_id `{}`: {err}", ctx.tenant_id),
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

fn parse_timestamp(raw: &str) -> NgcResult<Timestamp> {
    Timestamp::from_str(raw).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid RFC 3339 UTC timestamp `{raw}`: {err}"),
        )
    })
}

fn required_str<'a>(args: &'a JsonMap<String, JsonValue>, key: &str) -> NgcResult<&'a str> {
    match args.get(key).and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("missing required string argument `{key}`"),
        )),
    }
}

fn parse_bounded_u32(
    arg_val: Option<&JsonValue>,
    fallback: Option<u32>,
    default_val: u32,
    min: u32,
    max: u32,
    field: &str,
) -> NgcResult<u32> {
    let raw = match arg_val {
        None | Some(JsonValue::Null) => fallback.unwrap_or(default_val),
        Some(JsonValue::Number(num)) => {
            let signed = num
                .as_i64()
                .or_else(|| {
                    num.as_f64()
                        .filter(|f| f.is_finite() && f.fract() == 0.0)
                        .map(|f| f as i64)
                })
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("argument `{field}` must be an integer"),
                    )
                })?;
            if signed < 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("argument `{field}` must be within {min}..={max}, got {signed}"),
                ));
            }
            u32::try_from(signed).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("argument `{field}` exceeds maximum {max}"),
                )
            })?
        }
        Some(_) => {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("argument `{field}` must be an integer"),
            ));
        }
    };
    if raw < min || raw > max {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("argument `{field}` must be within {min}..={max}, got {raw}"),
        ));
    }
    Ok(raw)
}

fn parse_optional_visited_cap(arg_val: Option<&JsonValue>) -> NgcResult<Option<u32>> {
    match arg_val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(val) => {
            let cap =
                parse_bounded_u32(Some(val), None, 100_000, 1, MAX_VISITED_CAP, "visitedCap")?;
            Ok(Some(cap))
        }
    }
}

fn parse_direction(arg_val: Option<&JsonValue>) -> NgcResult<Direction> {
    match arg_val {
        None | Some(JsonValue::Null) => Ok(Direction::Outbound),
        Some(JsonValue::String(s)) => match s.to_ascii_uppercase().as_str() {
            "OUTBOUND" => Ok(Direction::Outbound),
            "INBOUND" => Ok(Direction::Inbound),
            "BOTH" => Ok(Direction::Both),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unsupported traverse direction `{s}`"),
            )),
        },
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument `direction` must be a string",
        )),
    }
}

fn parse_strategy(arg_val: Option<&JsonValue>) -> NgcResult<TraverseStrategy> {
    match arg_val {
        None | Some(JsonValue::Null) => Ok(TraverseStrategy::Bfs),
        Some(JsonValue::String(s)) => match s.to_ascii_uppercase().as_str() {
            "BFS" => Ok(TraverseStrategy::Bfs),
            "DFS" => Ok(TraverseStrategy::Dfs),
            "SHORTEST" => Ok(TraverseStrategy::Shortest),
            "WEIGHTED" => Ok(TraverseStrategy::Weighted),
            _ => Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unsupported traverse strategy `{s}`"),
            )),
        },
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument `strategy` must be a string",
        )),
    }
}

fn parse_edge_types(arg_val: Option<&JsonValue>) -> NgcResult<Option<Vec<EdgeType>>> {
    match arg_val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Array(items)) => {
            if items.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "argument `edgeTypes` must not be empty when supplied",
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "entries in `edgeTypes` must be strings",
                    )
                })?;
                out.push(EdgeType::new(s).map_err(CodeNgcError::from)?);
            }
            Ok(Some(out))
        }
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument `edgeTypes` must be a string array",
        )),
    }
}

fn selection_field_names(sel: Option<&Selection>) -> Vec<String> {
    match sel {
        Some(s) => s.fields.iter().map(|f| f.name.clone()).collect(),
        None => Vec::new(),
    }
}

fn resolve_return_fields(
    args: &JsonMap<String, JsonValue>,
    selected: &[String],
) -> NgcResult<Option<Vec<String>>> {
    match args.get("returnFields") {
        Some(JsonValue::Array(arr)) => {
            let mut fields = Vec::with_capacity(arr.len());
            for item in arr {
                let name = item.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "entries in `returnFields` must be non-empty strings",
                    )
                })?;
                fields.push(name.to_owned());
            }
            Ok(if fields.is_empty() {
                None
            } else {
                Some(fields)
            })
        }
        Some(JsonValue::Null) | None => {
            if selected.is_empty() {
                Ok(None)
            } else {
                Ok(Some(selected.to_vec()))
            }
        }
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument `returnFields` must be a string array",
        )),
    }
}

fn build_description(connector_id: String, spec_hash: String) -> ConnectorDescription {
    ConnectorDescription {
        connector_id,
        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::CodeGraph as i32,
        spec_hash,
        capabilities: Some(Capabilities {
            foreach_batch: true,
            predicate_ops: Vec::new(),
            order_by: false,
            pagination: PaginationKind::PaginationCursor as i32,
            native_traverse: true,
            subscribe: false,
            tasks: false,
            dry_run: false,
            idempotency: false,
            sketch: false,
            explain: false,
            as_of: true,
        }),
        limits: Some(Limits {
            max_batch_size: MAX_FOREACH_BATCH,
            max_in_flight: MAX_IN_FLIGHT,
            max_page_size: MAX_TRAVERSE_FIRST,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }),
        schema_sdl: CODE_GRAPH_SCHEMA_SDL.to_owned(),
        operations: vec![
            op_desc(
                "code_traverse",
                "Bounded native graph traversal from a code/doc node with depth, strategy, asOf, and returnFields slicing.",
            ),
            op_desc(
                "code_node",
                "Look up a single repository, file, module, symbol, doc, test, or concept node by id with optional asOf and returnFields.",
            ),
            op_desc(
                "code_search",
                "Full-text BM25 search over indexed code and documentation labels and summaries.",
            ),
            op_desc(
                "code_callers",
                "Find inbound callers, tests, and documentation referencing a target symbol or node.",
            ),
            op_desc(
                "code_outline",
                "Progressive-disclosure hierarchical outline over indexed repo/directory/file/module/symbol trees.",
            ),
            op_desc(
                "code_search_structural",
                "Deterministic vectorless/hybrid structural search fusing Block-Max WAND BM25, tree hierarchy, and 1-2 hop graph centrality.",
            ),
            op_desc(
                "code_symbol_slice",
                "Bounded L2 symbol source slice with citation hashes, line/byte spans, callers, and callees.",
            ),
        ],
        meta: Some(MetaSummary {
            node_categories: NODE_CATEGORIES.iter().map(|s| (*s).to_owned()).collect(),
            edge_predicates: EDGE_PREDICATES.iter().map(|s| (*s).to_owned()).collect(),
            synopsis_hint: String::from(
                "Repository code, symbol call, inheritance, test, vectorless tree outline, and documentation graph.",
            ),
        }),
        auth: None,
    }
}

fn op_desc(name: &str, description: &str) -> OperationDescriptor {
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
        cost_weight: 1,
        pagination: PaginationKind::PaginationCursor as i32,
        key_fields: vec![String::from("id")],
        annotations: Default::default(),
    }
}
